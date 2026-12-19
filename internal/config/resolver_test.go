package config

import (
	"os"
	"strings"
	"testing"
)

func TestNativeResolverConfig(t *testing.T) {
	raw, err := os.ReadFile("../../configs/macos.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if c, err := ParseResolver(raw); err != nil || !c.ResolverOnly || c.DNS.Port != 1053 || c.Gateway.Enabled || c.DNS.VIP.Enabled {
		t.Fatal(c, err)
	}
	if _, err := Parse(raw); err == nil {
		t.Fatal("Linux accepted resolver-only schema")
	}
	linux, err := os.ReadFile("../../configs/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ParseResolver(linux); err == nil {
		t.Fatal("accepted a gateway config")
	}
	for _, pair := range [][2]string{
		{"mode: resolver", "mode: gateway"},
		{"port: 1053", "port: 5353"},
		{"port: 1053", "port: 8053"},
		{"address: 127.0.0.1/32", "address: 0.0.0.0/0"},
		{"allowed_clients: [127.0.0.1/32]", "allowed_clients: [127.0.0.0/8]"},
		{"type: system", "type: udp\n      address: 127.0.0.1:1053"},
		{"type: system", "type: tcp\n      address: 127.0.0.1:8053"},
		{"type: system", "type: system\n      egress: home"},
		{"dns:", "dns:\n  virtual_ip: {enabled: true}"},
		{"dns:", "gateway: {enabled: true}\ndns:"},
		{"dns:", "rules: []\ndns:"},
		{"dns:", "geo_file: /unsupported\ndns:"},
		{"type: doh", "type: doh\n      interface: bad/name"},
		{"listen: 127.0.0.1", "listen: 0.0.0.0"},
	} {
		if _, err := ParseResolver([]byte(strings.Replace(string(raw), pair[0], pair[1], 1))); err == nil {
			t.Errorf("accepted %v", pair)
		}
	}
	lan := strings.NewReplacer("lo0", "en0", "address: 127.0.0.1/32", "address: 192.168.50.2/24", "[127.0.0.1/32]", "[192.168.50.100/32]", "port: 1053", "port: 53", "type: doh", "type: doh\n      interface: utun4").Replace(string(raw))
	if _, err := ParseResolver([]byte(lan)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{strings.ReplaceAll(lan, "192.168.50.", "203.0.113."), strings.Replace(lan, "192.168.50.100/32", "192.168.51.0/24", 1)} {
		if _, err := ParseResolver([]byte(bad)); err == nil {
			t.Fatal("accepted unsafe LAN")
		}
	}
}
