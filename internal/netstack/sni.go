package netstack

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/yitso/localhost53/internal/config"
	"github.com/yitso/localhost53/internal/resolver"
)

// Use Go's ClientHello parser, but discard any generated alert and replay
// every original byte to the target. No server keys, handshake or MITM.
type capture struct {
	net.Conn
	input io.Reader
}

func (c capture) Read(b []byte) (int, error)  { return c.input.Read(b) }
func (c capture) Write(b []byte) (int, error) { return len(b), nil }

func hello(conn net.Conn) (string, []byte) {
	var data bytes.Buffer
	var name string
	tap := capture{conn, io.TeeReader(io.LimitReader(conn, 64<<10), &data)}
	t := tls.Server(tap, &tls.Config{GetConfigForClient: func(info *tls.ClientHelloInfo) (*tls.Config, error) {
		name = info.ServerName
		return nil, errors.New("end of inspection")
	}})
	_ = t.Handshake()
	return name, data.Bytes()
}

type Proxy struct {
	DNS  *resolver.Handler
	dial func(context.Context, string, netip.AddrPort, string) (net.Conn, error)
}

func (p Proxy) connect(ctx context.Context, addr, name string, port uint16) (net.Conn, error) {
	src, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, err
	}
	name = config.Domain(name)
	g, ok := p.DNS.Grant(src.Addr().Unmap(), name)
	if !ok || name == "" {
		return nil, errors.New("unapproved name")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if config.ProxySpace.Contains(g.Target) {
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", name+".")
		if err != nil || !slices.Contains(ips, g.Target) {
			return nil, errors.New("stale tunnel address")
		}
	}
	dial := p.dial
	if dial == nil {
		dial = hostDial
	}
	return dial(ctx, "tcp4", netip.AddrPortFrom(g.Target, port), g.Device)
}

func (p Proxy) secure(ctx context.Context, client net.Conn) {
	defer client.Close()
	stop := context.AfterFunc(ctx, func() { client.Close() })
	defer stop()
	client.SetDeadline(time.Now().Add(8 * time.Second))
	name, buf := hello(client)
	if name == "" {
		return
	}
	server, err := p.connect(ctx, client.RemoteAddr().String(), name, 443)
	if err != nil {
		return
	}
	defer server.Close()
	server.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err = server.Write(buf); err != nil {
		return
	}
	client.SetDeadline(time.Time{})
	server.SetWriteDeadline(time.Time{})
	bridge(ctx, client, server, true)
}

// Each plain HTTP request is authorized separately, even on a reused socket.
// Absolute-form requests, CONNECT and protocol switching are forbidden.
func (p Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSuffix(r.Host, ":80")
	if r.Method == "CONNECT" || r.URL.IsAbs() || r.URL.Host != "" || r.Header.Get("Upgrade") != "" || strings.Contains(name, ":") {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	conn, err := p.connect(r.Context(), r.RemoteAddr, name, 80)
	if err != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	defer conn.Close()
	proxy := httputil.ReverseProxy{
		Rewrite: func(req *httputil.ProxyRequest) {
			req.Out.URL.Scheme = "http"
			req.Out.URL.Host = name
			req.Out.Host = r.Host
		},
		Transport:    &http.Transport{DisableKeepAlives: true, DisableCompression: true, ResponseHeaderTimeout: 15 * time.Second, DialContext: func(context.Context, string, string) (net.Conn, error) { return conn, nil }},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(http.StatusBadGateway) },
	}
	proxy.ServeHTTP(w, r)
}
func (p Proxy) Serve(ctx context.Context, ln net.Listener, secure bool) error {
	if !secure {
		srv := &http.Server{Handler: p, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 60 * time.Second, WriteTimeout: 60 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 32768}
		stop := context.AfterFunc(ctx, func() { srv.Close() })
		defer stop()
		return srv.Serve(ln)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go p.secure(ctx, c)
	}
}
