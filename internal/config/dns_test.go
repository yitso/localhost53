package config

import (
	"os"
	"strings"
	"testing"
)

func TestResolverValidation(t *testing.T) {
	b, err := os.ReadFile("../../configs/split-dns.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(b)
	if err != nil || len(c.DNS.DNSRules) != 2 {
		t.Fatal(err)
	}
	for _, tc := range [][2]string{
		{"type: dot", "type: udp"},
		{"type: doh", "type: made-up"},
		{"8.8.8.8:853", "192.168.50.241:853"},
		{"bootstrap: [1.1.1.1, 1.0.0.1]", "bootstrap: [192.168.50.2]"},
		{"bootstrap: [1.1.1.1, 1.0.0.1]", "bootstrap: []"},
		{"https://", "http://"},
		{"https://", "https://user:pass@"},
		{"fallback: encrypted-backup", "fallback: private"},
		{"fallback: router", "fallback: unknown"},
		{"default_resolver: home-dns", "default_resolver: missing"},
		{"resolver: private", "resolver: missing"},
		{"egress: secondary", "egress: missing"},
		{"domain: [github.com]", "domain: [bad..name]"},
		{"type: interface", "type: system"},
		{"dns:\n", "dns:\n  upstream: ['1.1.1.1:53']\n"},
		{"dns:\n", "dns:\n  encrypted: {dot_port: 853}\n"},
	} {
		if _, err := Parse([]byte(strings.Replace(string(b), tc[0], tc[1], 1))); err == nil {
			t.Errorf("accepted %v", tc)
		}
	}
}
