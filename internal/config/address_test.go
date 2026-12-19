package config

import (
	"os"
	"strings"
	"testing"
)

func TestAddressModes(t *testing.T) {
	read := func(name string) string {
		b, e := os.ReadFile("../../configs/" + name + ".yaml")
		if e != nil {
			t.Fatal(e)
		}
		return string(b)
	}
	for _, v := range []struct {
		file, mode, confirm string
		mac                 bool
	}{
		{"example", "lan", "192.168.50.240-192.168.50.250", false},
		{"routed", "routed", "", false},
		{"sni", "sni", "", false},
		{"sni", "sni", "", true},
		{"macos-bridge", "lan", "192.168.50.2,192.168.50.240-192.168.50.243", true},
		{"macos-userspace", "lan", "", true},
		{"macos-routed", "routed", "", true},
	} {
		parse := Parse
		if v.mac {
			parse = ParseMac
		}
		c, e := parse([]byte(read(v.file)))
		if e != nil {
			t.Fatal(v.file, e)
		}
		if c.AddressMode() != v.mode || c.Confirm(v.confirm) != nil || c.Confirm(v.confirm+"0") == nil || v.confirm != "" && c.Confirm("") == nil {
			t.Fatal(v.file, c.Reservation())
		}
	}
	lan, routed, bridge, sni := read("example"), read("routed"), read("macos-bridge"), read("sni")
	for _, bad := range []string{
		strings.Replace(lan, "mode: lan", "", 1), strings.Replace(lan, "mode: lan", "mode: routed", 1),
		strings.Replace(lan, "192.168.50.0/24", "192.168.50.240/32", 1),
		"excluded_networks: [192.168.50.245/32]\n" + lan,
		strings.Replace(routed, "198.18.0.0/15", "172.30.53.128/26", 1),
		strings.ReplaceAll(routed, "172.30.53.", "198.18.1."),
		strings.ReplaceAll(routed, "172.30.53.", "192.168.50."),
		strings.ReplaceAll(routed, "172.30.53.", "8.8.8."),
		strings.Replace(routed, "gateway:\n  enabled: true", "gateway:\n  enabled: false", 1),
		strings.Replace(sni, "https_port: 443", "https_port: 53", 1),
		strings.Replace(sni, "domain_suffix: [example.com]", "ports: [80]", 1),
	} {
		if _, e := Parse([]byte(bad)); e == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	for _, bad := range []string{strings.Replace(bridge, "192.168.50.1\n", "192.168.50.240\n", 1), strings.Replace(bridge, "52:54:00:12:34:56", "02:00:00:00:53:01", 1), strings.Replace(bridge, "198.18.0.0/15", "192.168.50.2/32", 1)} {
		if _, e := ParseMac([]byte(bad)); e == nil {
			t.Fatal("unsafe bridge accepted")
		}
	}
}
