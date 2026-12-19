package netstack

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/yitso/localhost53/internal/config"
	"github.com/yitso/localhost53/internal/fakeip"
	"github.com/yitso/localhost53/internal/policy"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func example(t testing.TB) *config.Config {
	t.Helper()
	b, err := os.ReadFile("../../configs/macos-userspace.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.ParseMac(b)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
func attach(t testing.TB, ctx context.Context, g *Gateway) *stack.Stack {
	t.Helper()
	dir, err := os.MkdirTemp("", "l53")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(dir) })
	ln, err := net.Listen("unix", filepath.Join(dir, "eth"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(ctx)
	finished := make(chan error, 1)
	go func() { finished <- g.Serve(ctx, ln) }()
	conn, err := net.Dial("unix", ln.Addr().String())
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	p := netip.MustParsePrefix("10.53.0.2/24")
	s, ch, err := makeStack(guestMAC, p)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	routes := s.GetRouteTable()
	s.SetRouteTable(append(routes, tcpip.Route{NIC: 1, Destination: header.IPv4EmptySubnet, Gateway: tcpip.AddrFrom4([4]byte{10, 53, 0, 1})}))
	done := make(chan struct{})
	go func() { defer close(done); pump(ctx, conn, ch, nil) }()
	t.Cleanup(func() {
		cancel()
		conn.Close()
		<-done
		s.Destroy()
		select {
		case err := <-finished:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(8 * time.Second):
			t.Error("gateway did not stop")
		}
	})
	return s
}

func guestDial(t testing.TB, ctx context.Context, s *stack.Stack, ip netip.Addr, port uint16, stream bool) net.Conn {
	t.Helper()
	a := tcpip.FullAddress{Addr: tcpip.AddrFrom4(ip.As4()), Port: port}
	var c net.Conn
	var err error
	if stream {
		c, err = gonet.DialContextTCP(ctx, s, a, ipv4.ProtocolNumber)
	} else {
		c, err = gonet.DialUDP(s, nil, &a, ipv4.ProtocolNumber)
	}
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(4 * time.Second))
	return c
}

func queryVIP(t *testing.T, c net.Conn, stream bool) netip.Addr {
	t.Helper()
	defer c.Close()
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	b, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if stream {
		b = append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)
	}
	if _, err = c.Write(b); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4096)
	var n int
	if stream {
		var size uint16
		if err = binary.Read(c, binary.BigEndian, &size); err != nil {
			t.Fatal(err)
		}
		n, err = io.ReadFull(c, buf[:size])
	} else {
		n, err = c.Read(buf)
	}
	if err != nil {
		t.Fatal(err)
	}
	var r dns.Msg
	if err = r.Unpack(buf[:n]); err != nil || r.Id != q.Id || len(r.Answer) < 1 {
		t.Fatalf("DNS: %v %s", err, &r)
	}
	return netip.MustParseAddr(r.Answer[0].(*dns.A).A.String())
}

// The guest runs an independent IP stack. Only the final host connect is
// redirected to local echo services. No interface or public network is used.
func TestGuest(t *testing.T) {
	for _, mode := range []string{"lan", "routed"} {
		t.Run(mode, func(t *testing.T) { exerciseGuest(t, mode) })
	}
}
func exerciseGuest(t *testing.T, mode string) {
	c := example(t)
	if mode == "routed" {
		c.DNS.VIP.Mode = mode
		c.DNS.VIP.Start = netip.MustParseAddr("172.30.53.1")
		c.DNS.VIP.End = netip.MustParseAddr("172.30.53.20")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	real := netip.MustParseAddr("203.0.113.8")
	upstream, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: upstream, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg).SetReply(q)
		r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IP(real.AsSlice())}}
		w.WriteMsg(r)
	})}
	go srv.ActivateAndServe()
	defer srv.Shutdown()
	c.DNS.Resolvers = []config.Resolver{{Name: "mac", Type: "udp", Address: netip.MustParseAddrPort(upstream.LocalAddr().String())}}
	dir := t.TempDir()
	g, err := New(c, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.DNS.Close)
	tl, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tl.Close()
	go func() {
		x, err := tl.Accept()
		if err != nil {
			return
		}
		defer x.Close()
		x.SetDeadline(time.Now().Add(8 * time.Second))
		if b, err := io.ReadAll(x); err == nil {
			x.Write(append([]byte("reply "), b...))
		}
	}()
	ul, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ul.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, a, err := ul.ReadFrom(buf)
			if err != nil {
				return
			}
			ul.WriteTo(buf[:n], a)
		}
	}()
	g.dial = func(ctx context.Context, network string, target netip.AddrPort, dev string) (net.Conn, error) {
		if target.Addr() != real || dev != "system" {
			return nil, fmt.Errorf("unexpected target %s via %s", target, dev)
		}
		var d net.Dialer
		if network == "tcp4" && target.Port() == 443 {
			return d.DialContext(ctx, network, tl.Addr().String())
		}
		if network == "udp4" && target.Port() == 1234 {
			return d.DialContext(ctx, network, ul.LocalAddr().String())
		}
		return nil, fmt.Errorf("invalid port %s", target)
	}
	guest := attach(t, ctx, g)
	vip := c.DNS.VIP.Start
	for _, stream := range []bool{false, true} {
		a := queryVIP(t, guestDial(t, ctx, guest, c.Server.Address.Addr(), 53, stream), stream)
		if a != vip {
			t.Fatalf("VIP %s", a)
		}
	}
	tcp := guestDial(t, ctx, guest, vip, 443, true)
	defer tcp.Close()
	if _, err = tcp.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if busy, _ := g.Active(vip); !busy {
		t.Fatal("missing flow pin")
	}
	next := *c
	next.Rules = nil
	if err = g.DNS.Reload(&next); err != nil {
		t.Fatal(err)
	}
	if err = tcp.(*gonet.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(tcp); err != nil || string(b) != "reply hello" {
		t.Fatalf("TCP %q %v", b, err)
	}
	for _, ip := range []netip.Addr{vip, real} {
		udp := guestDial(t, ctx, guest, ip, 1234, false)
		defer udp.Close()
		for _, msg := range []string{"hello", "world!"} {
			if _, err = udp.Write([]byte(msg)); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 64)
			if n, err := udp.Read(buf); err != nil || string(buf[:n]) != msg {
				t.Fatalf("UDP %s %q %v", ip, buf[:n], err)
			}
		}
	}
	_, _, stats := g.Snapshot()
	if stats.TCP != 1 || stats.UDP != 2 || !stats.Connected {
		t.Fatalf("bad counters %+v", stats)
	}
	recovered, err := New(&next, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer recovered.DNS.Close()
	if dst, _, release := recovered.reserve(c.Server.Clients[0].Addr(), vip, 6, 443); release == nil || dst.Addr() != real {
		t.Fatal("missing persisted mapping")
	} else {
		release()
	}
}

func TestIsolation(t *testing.T) {
	c := example(t)
	g, err := New(c, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer g.DNS.Close()
	for _, addr := range []string{"10.53.0.201", "10.0.0.1", "127.0.0.1", "169.254.169.254", "100.64.0.1", "192.168.1.1", "224.0.0.1"} {
		if _, _, release := g.reserve(c.Server.Clients[0].Addr(), netip.MustParseAddr(addr), 6, 443); release != nil {
			t.Errorf("allowed %s", addr)
		}
	}
	if _, err = hostDial(t.Context(), "tcp4", netip.MustParseAddrPort("203.0.113.1:443"), "localhost53-no-such-device"); err == nil {
		t.Fatal("missing interface allowed")
	}
}

func TestHostProxyIsolation(t *testing.T) {
	c := example(t)
	ip := netip.MustParseAddr("198.18.0.22")
	src := c.Server.Clients[0].Addr()
	lease := fakeip.Lease{VIP: c.DNS.VIP.Start, Real: ip, Domain: "example.com", Clients: []netip.Addr{src}, Until: time.Now().Add(time.Minute), Choices: []policy.Choice{{Egress: "default"}}}
	c.Egress[0].Interface = "utun2"
	if validLease(c, lease) {
		t.Fatal("proxy mappings enabled by default")
	}
	c.HostFakeIP = true
	for _, dev := range []string{"system", "en0", "utun", "utun0x"} {
		c.Egress[0].Interface = dev
		if validLease(c, lease) {
			t.Fatalf("accepted %s", dev)
		}
	}
	c.Egress[0].Interface = "utun2"
	if !validLease(c, lease) {
		t.Fatal("rejected pinned proxy")
	}
	g := Gateway{cfg: c, bindings: fakeip.State{Leases: []fakeip.Lease{lease}}, busy: map[netip.Addr]int{}}
	if _, _, release := g.reserve(src, ip, 6, 443); release != nil {
		t.Fatal("admitted a direct fake IP")
	}
	target, dev, release := g.reserve(src, lease.VIP, 6, 443)
	if release == nil || target.Addr() != ip || dev != "utun2" {
		t.Fatal("bad proxy selection")
	}
	release()
}
