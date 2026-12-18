package netstack

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/yitso/localhost53/internal/config"
)

// Opt in separately from the offline suite. TLS terminates in the guest.
func TestPublicHTTPS(t *testing.T) {
	if os.Getenv("LOCALHOST53_TEST_HTTPS") != "1" {
		t.Skip("requires system DNS and Internet access")
	}
	c := example(t)
	if dev := os.Getenv("LOCALHOST53_TEST_UTUN"); dev != "" {
		if !config.IsTunnel(dev) {
			t.Fatal("expected utun device")
		}
		raw, err := os.ReadFile("../../configs/macos-userspace.yaml")
		if err != nil {
			t.Fatal(err)
		}
		profile := strings.Replace(string(raw), "interface: system", "interface: "+dev, 1) + "\nhost_fake_ip: true\n"
		c, err = config.ParseMac([]byte(profile))
		if err != nil {
			t.Fatal(err)
		}
	}
	g, err := New(c, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(g.DNS.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	s := attach(t, ctx, g)
	vip := queryVIP(t, guestDial(t, ctx, s, c.Server.Address.Addr(), 53, false), false)
	if !c.DNS.VIP.Contains(vip) {
		t.Fatal("no virtual address returned")
	}
	conn := tls.Client(guestDial(t, ctx, s, vip, 443, true), &tls.Config{ServerName: "example.com"})
	defer conn.Close()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, "https://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = req.Write(conn); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	t.Logf("example.com through %s: %s", vip, resp.Status)
	if resp.StatusCode != http.StatusOK {
		t.Fatal("unexpected HTTPS status")
	}
}

// One MiB uploads, acknowledged by one byte each. Includes a second gVisor
// stack for the guest, frame serialization and macOS loopback. No WAN or VM.
func BenchmarkGuestTCP(b *testing.B) {
	c := example(b)
	g, err := New(c, b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(g.DNS.Close)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	const size = 1 << 20
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			if _, err := io.CopyN(io.Discard, conn, size); err != nil {
				return
			}
			if _, err := conn.Write([]byte{1}); err != nil {
				return
			}
		}
	}()
	g.dial = func(ctx context.Context, network string, _ netip.AddrPort, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, ln.Addr().String())
	}
	ctx, cancel := context.WithTimeout(b.Context(), time.Minute)
	defer cancel()
	guest := attach(b, ctx, g)
	conn := guestDial(b, ctx, guest, netip.MustParseAddr("203.0.113.9"), 443, true)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(time.Minute))
	buf := make([]byte, size)
	b.SetBytes(size)
	for b.Loop() {
		if n, err := conn.Write(buf); err != nil || n != size {
			b.Fatalf("upload %d %v", n, err)
		}
		if _, err := io.ReadFull(conn, buf[:1]); err != nil {
			b.Fatal(err)
		}
	}
}
