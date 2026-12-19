package netstack

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/netutil"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/link/ethernet"
	"gvisor.dev/gvisor/pkg/tcpip/network/arp"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"

	"github.com/yitso/localhost53/internal/config"
)

const (
	gatewayMAC = "\x02\x00\x00\x00\x53\x01"
	guestMAC   = "\x52\x54\x00\x12\x34\x56"
	maxFrame   = 1514
)

func (g *Gateway) Serve(ctx context.Context, ln net.Listener) error {
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	for {
		peer, err := ln.Accept()
		if ctx.Err() != nil {
			if peer != nil {
				peer.Close()
			}
			return nil
		}
		if err != nil {
			return err
		}
		err = g.session(ctx, peer)
		peer.Close()
		if err != nil && !errors.Is(err, io.EOF) && ctx.Err() == nil {
			slog.Warn("virtual Ethernet session ended", "error", err)
		}
	}
}

func makeStack(mac tcpip.LinkAddress, p netip.Prefix) (*stack.Stack, *channel.Endpoint, error) {
	ch := channel.New(256, maxFrame, mac)
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, arp.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
	if e := s.CreateNIC(1, ethernet.New(ch)); e != nil {
		s.Destroy()
		return nil, nil, errors.New(e.String())
	}
	a := tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4(p.Addr().As4()), PrefixLen: p.Bits()}
	if e := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: a}, stack.AddressProperties{}); e != nil {
		s.Destroy()
		return nil, nil, errors.New(e.String())
	}
	s.SetRouteTable([]tcpip.Route{{Destination: a.Subnet(), NIC: 1}})
	return s, ch, nil
}

func (g *Gateway) session(ctx context.Context, peer net.Conn) error {
	c, _, _ := g.Snapshot()
	s, ch, err := makeStack(tcpip.LinkAddress(linkMAC(c)), c.Server.Address)
	if err != nil {
		return err
	}
	defer s.Destroy()
	// These flags affect only the in-memory NIC. Off-subnet destinations
	// terminate here and replies retain the destination IP seen by the guest.
	for _, e := range []tcpip.Error{
		s.SetPromiscuousMode(1, true), s.SetSpoofing(1, true),
	} {
		if e != nil {
			return errors.New(e.String())
		}
	}
	for _, client := range c.Server.Clients {
		ip := client.Addr()
		if e := s.AddStaticNeighbor(1, ipv4.ProtocolNumber, tcpip.AddrFrom4(ip.As4()), tcpip.LinkAddress(clientMAC(c, ip))); e != nil {
			return errors.New(e.String())
		}
	}
	for ip := c.DNS.VIP.Start; c.DNS.VIP.LAN() && c.DNS.VIP.Contains(ip); ip = ip.Next() {
		a := tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4(ip.As4()), PrefixLen: 32}
		if e := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: a}, stack.AddressProperties{}); e != nil {
			return errors.New(e.String())
		}
	}
	addr := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(c.Server.Address.Addr().As4()), Port: 53}
	tl, err := gonet.ListenTCP(s, addr, ipv4.ProtocolNumber)
	if err != nil {
		return err
	}
	defer tl.Close()
	ul, err := gonet.DialUDP(s, &addr, nil, ipv4.ProtocolNumber)
	if err != nil {
		return err
	}
	defer ul.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	g.forward(ctx, s)
	for _, server := range []*dns.Server{
		{Listener: netutil.LimitListener(tl, c.DNS.Concurrency), Handler: g.DNS},
		{PacketConn: ul, UDPSize: 4096, Handler: g.DNS},
	} {
		ready := make(chan struct{})
		server.NotifyStartedFunc = func() { close(ready) }
		done := make(chan error, 1)
		go func() { done <- server.ActivateAndServe(); cancel() }()
		select {
		case <-ready:
			defer server.Shutdown()
		case err := <-done:
			return err
		}
	}
	g.mu.Lock()
	g.stats.Connected = true
	g.mu.Unlock()
	defer func() { g.mu.Lock(); g.stats.Connected = false; g.mu.Unlock() }()
	var collision error
	err = pump(ctx, peer, ch, func(frame []byte) bool {
		if collision == nil {
			collision = conflict(c, frame)
		}
		if collision != nil {
			cancel()
			return false
		}
		return allowed(c, frame)
	})
	if collision != nil {
		return collision
	}
	cancel()
	return err
}

func allowed(c *config.Config, b []byte) bool {
	if len(b) < 34 {
		return false
	}
	dest := string(b[:6])
	gatewayMAC := linkMAC(c)
	guestMAC := string(b[6:12])
	authorized := func(src []byte) bool {
		ip := netip.AddrFrom4([4]byte(src))
		return c.Server.Allowed(ip) && clientMAC(c, ip) == guestMAC
	}
	switch binary.BigEndian.Uint16(b[12:14]) {
	case 0x806:
		if len(b) < 42 || dest != gatewayMAC && dest != "\xff\xff\xff\xff\xff\xff" || string(b[14:22]) != "\x00\x01\x08\x00\x06\x04\x00\x01" || string(b[22:28]) != guestMAC {
			return false
		}
		target := netip.AddrFrom4([4]byte(b[38:42]))
		return authorized(b[28:32]) && (target == c.Server.Address.Addr() || c.DNS.VIP.LAN() && c.DNS.VIP.Contains(target))
	case 0x800:
		return dest == gatewayMAC && b[14]>>4 == 4 && (b[23] == 6 || b[23] == 17) && authorized(b[26:30])
	}
	return false
}

// QEMU stream framing: a big-endian 32-bit length, then one Ethernet frame.
func pump(ctx context.Context, peer net.Conn, ch *channel.Endpoint, accept func([]byte) bool) error {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(ctx, func() { peer.Close() })
	done := make(chan struct{})
	defer func() { cancel(); <-done; stop() }()
	go func() {
		defer close(done)
		defer cancel()
		for {
			p := ch.ReadContext(ctx)
			if p == nil {
				return
			}
			v := p.ToView()
			p.DecRef()
			var size [4]byte
			binary.BigEndian.PutUint32(size[:], uint32(v.Size()))
			out := net.Buffers{size[:], v.AsSlice()}
			peer.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_, err := out.WriteTo(peer)
			v.Release()
			if err != nil {
				return
			}
		}
	}()
	for {
		b, err := readFrame(peer)
		if err != nil {
			return err
		}
		if accept != nil && !accept(b) {
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
		ch.InjectInbound(0, pkt)
		pkt.DecRef()
	}
}
