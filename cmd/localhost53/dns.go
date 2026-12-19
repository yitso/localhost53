//go:build linux || darwin

package main

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/miekg/dns"
	"github.com/yitso/localhost53/internal/config"
	"github.com/yitso/localhost53/internal/resolver"
	"golang.org/x/net/netutil"
)

type secureDNS struct {
	dot, doh net.Listener
}
type allowedListener struct {
	net.Listener
	server config.Server
}

func (l allowedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		addr, err := netip.ParseAddrPort(conn.RemoteAddr().String())
		if err == nil && l.server.Allowed(addr.Addr().Unmap()) {
			return conn, nil
		}
		conn.Close()
	}
}
func (s *secureDNS) close() {
	if s.dot != nil {
		s.dot.Close()
	}
	if s.doh != nil {
		s.doh.Close()
	}
}
func (s *secureDNS) listen(c *config.Config) error {
	x := c.DNS.Encrypted
	if x.DoTPort == 0 && x.DoHPort == 0 {
		return nil
	}
	pair, err := tls.LoadX509KeyPair(x.Certificate, x.PrivateKey)
	if err != nil {
		return err
	}
	lc := lanConfig(c)
	for port, target := range map[uint16]*net.Listener{x.DoTPort: &s.dot, x.DoHPort: &s.doh} {
		if port == 0 {
			continue
		}
		addr := netip.AddrPortFrom(c.Server.Address.Addr(), port)
		l, err := lc.Listen(context.Background(), "tcp4", addr.String())
		if err != nil {
			return err
		}
		limited := netutil.LimitListener(allowedListener{l, c.Server}, c.DNS.Concurrency)
		cfg := &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12, NextProtos: []string{"dot"}}
		if port == x.DoHPort {
			cfg.NextProtos = []string{"h2", "http/1.1"}
		}
		*target = tls.NewListener(limited, cfg)
	}
	return nil
}
func (s *secureDNS) serve(h *resolver.Handler, failed chan<- error) func() {
	var servers []func()
	if s.dot != nil {
		srv := &dns.Server{Listener: s.dot, Handler: h, ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second}
		go func() { failed <- srv.ActivateAndServe() }()
		servers = append(servers, func() { srv.Shutdown() })
	}
	if s.doh != nil {
		srv := &http.Server{Handler: h, ReadHeaderTimeout: 4 * time.Second, ReadTimeout: 6 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 16384, IdleTimeout: 30 * time.Second}
		go func() { failed <- srv.Serve(s.doh) }()
		servers = append(servers, func() { srv.Close() })
	}
	return func() {
		for _, stop := range servers {
			stop()
		}
	}
}

func listeners(c *config.Config) (net.PacketConn, net.Listener, error) {
	lc := lanConfig(c)
	port := c.DNS.Port
	if port == 0 {
		port = 53
	}
	addr := netip.AddrPortFrom(c.Server.Address.Addr(), port).String()
	udp, err := lc.ListenPacket(context.Background(), "udp4", addr)
	if err != nil {
		return nil, nil, err
	}
	tcp, err := lc.Listen(context.Background(), "tcp4", addr)
	if err != nil {
		udp.Close()
		return nil, nil, err
	}
	return udp, netutil.LimitListener(tcp, c.DNS.Concurrency), nil
}

func serveDNS(ctx context.Context, udp net.PacketConn, tcp net.Listener, secure *secureDNS, h *resolver.Handler, failed chan<- error) func() {
	var servers []*dns.Server
	probeCtx, stopProbes := context.WithCancel(ctx)
	probesDone := make(chan struct{})
	go func() {
		defer close(probesDone)
		h.Monitor(probeCtx)
	}()

	stopTLS := secure.serve(h, failed)
	for _, srv := range []*dns.Server{{PacketConn: udp, UDPSize: 4096}, {Listener: tcp}} {
		srv.Handler = h
		srv.ReadTimeout = 3 * time.Second
		srv.WriteTimeout = 3 * time.Second
		go func() { failed <- srv.ActivateAndServe() }()
		servers = append(servers, srv)
	}
	return func() {
		stopProbes()
		for _, srv := range servers {
			srv.Shutdown()
		}
		stopTLS()
		<-probesDone
		h.Close()
	}
}
