package config

import (
	"os"
	"strings"
	"testing"
)

func TestMacUserspace(t *testing.T) {
	b, err := os.ReadFile("../../configs/macos-userspace.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if c, err := ParseMac(b); err != nil || !c.Userspace || c.HostFakeIP {
		t.Fatal("invalid default", err)
	}
	if _, err = Parse(b); err == nil {
		t.Fatal("Linux accepted a macOS profile")
	}
	for _, change := range [][2]string{
		{"10.53.0.2/32", "10.53.0.0/24"},
		{"10.53.0.2/32", "10.53.0.200/32"},
		{"10.53.0.2/32", "10.53.0.1/32"},
		{"10.53.0.", "203.0.113."},
		{"allow_reload: true", "allow_edit: true"},
		{"interface: system", "interface: lo0"},
		{"interface: system", "interface: system\n    table: 300"},
		{"domain_suffix: [example.com]", "protocol: icmp"},
		{"mode: userspace", "mode: resolver"},
		{"type: system", "type: udp\n      address: 127.0.0.1:8054"},
	} {
		if _, err := ParseMac([]byte(strings.ReplaceAll(string(b), change[0], change[1]))); err == nil {
			t.Errorf("accepted %v", change)
		}
	}
	if _, err := ParseMac([]byte(string(b) + "\nhost_fake_ip: true\n")); err == nil {
		t.Fatal("missing utun exit")
	}
	tunnel := strings.Replace(string(b), "interface: system", "interface: utun1", 1) + "\nhost_fake_ip: true\n"
	if c, err := ParseMac([]byte(tunnel)); err != nil || !c.HostFakeIP {
		t.Fatal("tunnel profile", err)
	}
	if _, err := ParseMac([]byte(strings.Replace(tunnel, "type: system", "type: udp\n      address: 1.1.1.1:53", 1))); err == nil {
		t.Fatal("accepted host fake IP with custom DNS")
	}
}
