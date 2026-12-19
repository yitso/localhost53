package config

import (
	"os"
	"strings"
	"testing"
)

func TestValidation(t *testing.T) {
	raw, err := os.ReadFile("../../configs/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(raw); err != nil {
		t.Fatal(err)
	}
	for _, p := range [][2]string{
		{"lan_interface", "wan_interface"}, {"ttl: 60", "ttl: 1.3"}, {"ports: [123]", "ports: [123, 123]"}, {"ports: [123]", "ports: []"}, {"protocol: udp", "protocol: null"}, {"192.168.50.240", "192.168.50.1"}, {"192.168.50.250", "192.168.51.1"},
		{"192.168.50.0/24", "0.0.0.0/0"}, {"1.1.1.1:53", "192.168.50.2:53"}, {"1.1.1.1:53", "192.168.50.241:53"},
		{"ttl: 60", "ttl: -1"}, {"table: 10532", "table: 10531"}, {"id: 2", "id: 1"}, {"default_egress: home", "default_egress: none"},
		{"10.20.0.0/24", "10.20.0.1/24"}, {"protocol: udp", "protocol: icmp"}, {"chatgpt.com", "bad..name"}, {"id: 1", "id: 1\n    fallback: home"},
		{"mark_shift: 16", "mark_shift: 25"}, {"concurrency: 64", "concurrency: 0"},
		{"server:", "web: {listen: '0.0.0.0:8053'}\nserver:"},
		{"server:", "web: {listen: '127.0.0.1:53'}\nserver:"},
		{"server:", "web: {allow_reload: true}\nserver:"},
	} {
		if _, err := Parse([]byte(strings.Replace(string(raw), p[0], p[1], 1))); err == nil {
			t.Errorf("accepted %v", p)
		}
	}
	if _, err := Parse(append(raw, []byte("\n---\nmore: true")...)); err == nil {
		t.Fatal("multiple documents")
	}
}
