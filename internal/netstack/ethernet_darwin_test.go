package netstack

import (
	"encoding/binary"
	"github.com/yitso/localhost53/internal/config"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// Only an in-memory stream. Nothing is transmitted on a host interface.
func TestBridgeConflict(t *testing.T) {
	cfg, err := os.ReadFile("../../configs/macos-bridge.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c, err := config.ParseMac(cfg)
	if err != nil {
		t.Fatal(err)
	}
	client := c.Server.Clients[0].Addr()
	mac := clientMAC(c, client)
	reply := func(ip []byte) []byte {
		f := make([]byte, 64)
		binary.BigEndian.PutUint32(f, 60)
		copy(f[4:], linkMAC(c))
		copy(f[10:], mac)
		copy(f[16:], []byte{8, 6, 0, 1, 8, 0, 6, 4, 0, 2})
		copy(f[26:], mac)
		copy(f[32:], ip)
		return f
	}
	p := c.DNS.VIP
	for _, occupied := range []bool{true, false} {
		a, b := net.Pipe()
		done := make(chan error, 1)
		go func() { done <- preflight(a, c); a.Close() }()
		b.SetDeadline(time.Now().Add(6 * time.Second))
		for round := 0; round < 3; round++ {
			for i := 0; i < 6; i++ {
				f, e := readFrame(b)
				if e != nil {
					t.Fatal(e)
				}
				if string(f[28:32]) != "\x00\x00\x00\x00" || i == 2 && string(f[38:42]) != string(p.Start.AsSlice()) {
					t.Fatal("unexpected probe")
				}
			}
			ip := c.Bridge.Witness
			if occupied {
				ip = p.Start
			}
			if _, e := b.Write(reply(ip.AsSlice())); e != nil {
				t.Fatal(e)
			}
			if occupied {
				break
			}
		}
		e := <-done
		b.Close()
		if occupied && (e == nil || !strings.Contains(e.Error(), "192.168.50.240")) || !occupied && e != nil {
			t.Fatal(e)
		}
	}
	f := reply(client.AsSlice())[4:]
	f[21] = 1
	copy(f[38:], p.Start.AsSlice())
	if !allowed(c, f) || conflict(c, f) != nil {
		t.Fatal("allowed client blocked")
	}
	f[10] ^= 1
	f[26] ^= 1
	if allowed(c, f) {
		t.Fatal("wrong client MAC admitted")
	}
	copy(f[28:], p.Start.AsSlice())
	if conflict(c, f) == nil {
		t.Fatal("late conflict ignored")
	}
	clear(f[28:32])
	if conflict(c, f) == nil {
		t.Fatal("simultaneous probe ignored")
	}
	c.DNS.VIP.Mode = "routed"
	if conflict(c, f) != nil || allowed(c, f) {
		t.Fatal("routed address treated as on-link")
	}
}
