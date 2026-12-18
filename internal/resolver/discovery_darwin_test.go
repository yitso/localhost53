package resolver

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestScopedDNS(t *testing.T) {
	const out = `DNS configuration
resolver #1
  domain : corp.example
  nameserver[0] : 10.0.0.1
  flags : Supplemental, Request A records
resolver #2
  nameserver[0] : 192.0.2.1
  nameserver[1] : ::1
  if_index : 6 (en0)
resolver #3
  nameserver[0] : 192.0.2.9
  options : mdns
resolver #4
  nameserver[0] : 192.0.2.7
  flags : Supplemental
DNS configuration (for scoped queries)
resolver #1
  nameserver[0] : 192.0.2.2
  if_index : 6 (en0)
resolver #2
  nameserver[0] : 192.0.2.5
  port : 8053
  if_index : 12 (utun7)
resolver #3
  nameserver[0] : 192.0.2.6
  port : 853
  if_index : 12 (utun7)
DNS configuration (for service-specific queries)
resolver #1
  nameserver[0] : 10.0.0.2
  if_index : 6 (en0)
`
	for device, want := range map[string]string{"": "192.0.2.1:53", "en0": "192.0.2.2:53", "utun7": "192.0.2.5:8053"} {
		got := macServers(out, device)
		if len(got) != 1 || got[0].String() != want {
			t.Errorf("%q got %v", device, got)
		}
	}
	if len(macServers(out, "en99")) != 0 {
		t.Fatal("fell back to another device")
	}
}
func TestUnavailableDeviceFailsClosed(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for _, r := range []Route{{Device: "l53_missing0"}, {Device: "lo0", Mark: 1}} {
		lc := net.ListenConfig{Control: r.control}
		if conn, err := lc.ListenPacket(ctx, "udp4", "127.0.0.1:0"); err == nil {
			conn.Close()
			t.Fatal("accepted an invalid interface or packet mark")
		}
	}
}
