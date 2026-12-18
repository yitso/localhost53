package netstack

import (
	"context"
	"io"
	"net"
	"net/netip"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

func (g *Gateway) forward(ctx context.Context, s *stack.Stack) {
	tf := tcp.NewForwarder(s, 0, 64, func(r *tcp.ForwarderRequest) {
		id := r.ID()
		target, dev, release := g.reserve(netip.AddrFrom4(id.RemoteAddress.As4()), netip.AddrFrom4(id.LocalAddress.As4()), 6, id.LocalPort)
		if release == nil {
			r.Complete(true)
			return
		}
		defer release()
		host := g.connect(ctx, "tcp4", netip.AddrFrom4(id.LocalAddress.As4()), target, dev)
		if host == nil {
			r.Complete(true)
			return
		}
		defer host.Close()
		var q waiter.Queue
		ep, e := r.CreateEndpoint(&q)
		r.Complete(e != nil)
		if e != nil {
			return
		}
		guest := gonet.NewTCPConn(&q, ep)
		defer guest.Close()
		bridge(ctx, guest, host, true)
	})
	uf := udp.NewForwarder(s, func(r *udp.ForwarderRequest) bool {
		id := r.ID()
		target, dev, release := g.reserve(netip.AddrFrom4(id.RemoteAddress.As4()), netip.AddrFrom4(id.LocalAddress.As4()), 17, id.LocalPort)
		if release == nil {
			return true
		}
		// Register before returning so the next datagram finds this same flow.
		var q waiter.Queue
		ep, e := r.CreateEndpoint(&q)
		if e != nil {
			release()
			return true
		}
		guest := gonet.NewUDPConn(&q, ep)
		go func() {
			defer release()
			defer guest.Close()
			host := g.connect(ctx, "udp4", netip.AddrFrom4(id.LocalAddress.As4()), target, dev)
			if host == nil {
				return
			}
			defer host.Close()
			bridge(ctx, guest, host, false)
		}()
		return true
	})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tf.HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, uf.HandlePacket)
}

func (g *Gateway) connect(ctx context.Context, network string, vip netip.Addr, target netip.AddrPort, dev string) net.Conn {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if benchmarkRange.Contains(target.Addr()) && !g.confirm(ctx, vip, target.Addr()) {
		g.mu.Lock()
		g.stats.Denied++
		g.mu.Unlock()
		return nil
	}
	conn, err := g.dial(ctx, network, target, dev)
	g.mu.Lock()
	defer g.mu.Unlock()
	if err != nil {
		g.stats.DialErrors++
		return nil
	}
	if network == "tcp4" {
		g.stats.TCP++
	} else {
		g.stats.UDP++
	}
	return conn
}

// A single idle timer covers both directions. A TCP FIN leaves the reverse
// stream open. UDP keeps datagram boundaries including empty datagrams.
func bridge(ctx context.Context, a, b net.Conn, stream bool) {
	idle := 30 * time.Second
	if stream {
		idle = 5 * time.Minute
	}
	closeBoth := func() { a.Close(); b.Close() }
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	timer := time.AfterFunc(idle, closeBoth)
	defer timer.Stop()
	copyOne := func(dst, src net.Conn) {
		buf := make([]byte, 65535)
		for {
			n, err := src.Read(buf)
			if n > 0 || (!stream && err == nil) {
				timer.Reset(idle)
				if sent, e := dst.Write(buf[:n]); e != nil || sent != n {
					break
				}
			}
			if err != nil {
				if stream && err == io.EOF {
					if half, ok := dst.(interface{ CloseWrite() error }); ok && half.CloseWrite() == nil {
						return
					}
				}
				break
			}
		}
		closeBoth()
	}
	done := make(chan struct{})
	go func() { defer close(done); copyOne(a, b) }()
	copyOne(b, a)
	<-done
}
