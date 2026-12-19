package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v3"
)

type Bridge struct {
	Witness   netip.Addr
	Socket    string
	Interface string
	MAC       string
	Clients   map[netip.Addr]string
}

func (c *Config) checkBridge() error {
	b := c.Bridge
	if !c.Server.Address.Addr().Is4() || !c.Server.Host(b.Witness) || b.Witness == c.Server.Address.Addr() || c.DNS.VIP.Contains(b.Witness) || c.Server.Allowed(b.Witness) {
		return errors.New("configure a distinct, reachable LAN witness outside the client list and pool")
	}

	if !filepath.IsAbs(b.Socket) || filepath.Clean(b.Socket) != b.Socket || !iface.MatchString(b.Interface) || b.Interface == "lo0" || len(b.Clients) != len(c.Server.Clients) || len(b.Clients) == 0 {
		return errors.New("bridge requires a trusted absolute socket path, physical interface and one MAC per client")
	}
	seen := map[string]bool{}
	check := func(v string) bool {
		a, err := net.ParseMAC(v)
		if err != nil || len(a) != 6 || a[0]&1 != 0 || a.String() == "00:00:00:00:00:00" || seen[a.String()] {
			return false
		}
		seen[a.String()] = true
		return true
	}
	mac, _ := net.ParseMAC(b.MAC)
	if !check(b.MAC) || mac[0]&2 == 0 {
		return errors.New("use a distinct locally administered unicast bridge MAC")
	}
	for _, client := range c.Server.Clients {
		if !check(b.Clients[client.Addr()]) {
			return fmt.Errorf("missing, duplicate or invalid MAC for %s", client)
		}
	}
	c.Server.LAN = b.Interface
	return nil
}
func (p Pool) LAN() bool { return p.Enabled && p.Mode != "routed" } // old journals were on-link
func (p Pool) Overlaps(n netip.Prefix) bool {
	return p.Enabled && n.Addr().Is4() && (n.Contains(p.Start) || p.Contains(n.Masked().Addr()))
}

var ProxySpace = netip.MustParsePrefix("198.18.0.0/15")

func (p Pool) validRange(c *Config) bool {
	if !p.Start.Is4() || !p.End.Is4() || p.End.Less(p.Start) || p.Overlaps(ProxySpace) {
		return false
	}
	s := c.Server
	switch p.Mode {
	case "lan":
		return s.Host(p.Start) && s.Host(p.End) && !p.Contains(s.Address.Addr()) && (c.Userspace || len(s.LAN) <= 12)
	case "routed":
		return c.Gateway.Enabled && p.Start.IsPrivate() && p.End.IsPrivate() && !p.Overlaps(s.Address)
	}
	return false
}

func (c *Config) checkExclusions() error {
	if !prefixes(c.Exclude) || len(c.Exclude) > 128 {
		return errors.New("expected up to 128 canonical excluded IPv4 networks")
	}
	for _, n := range c.Exclude {
		if c.DNS.VIP.Overlaps(n) || c.Bridge != nil && n.Contains(c.Server.Address.Addr()) {
			return fmt.Errorf("address conflict with excluded network %s", n)
		}
	}
	return nil
}

// A physical LAN claim always requires a second, exact confirmation at run
// time. Downloaded samples and isolated virtual peers cannot claim a LAN.
func (c *Config) Reservation() string {
	if c.Userspace && c.Bridge == nil {
		return ""
	}
	var parts []string
	if c.Bridge != nil {
		parts = append(parts, c.Server.Address.Addr().String())
	}
	if p := c.DNS.VIP; p.LAN() {
		parts = append(parts, p.Start.String()+"-"+p.End.String())
	}
	return strings.Join(parts, ",")
}
func (c *Config) Confirm(arg string) error {
	if want := c.Reservation(); want != arg {
		if want == "" {
			return errors.New("no physical addresses to reserve")
		}
		return fmt.Errorf("reserve addresses outside DHCP and all static assignments first, then pass --confirm-reserved %s", want)
	}
	return nil
}
func (c *Config) AddressMode() string {
	if c.SNI.Enabled() {
		return "sni"
	}
	if c.DNS.VIP.Enabled {
		return c.DNS.VIP.Mode
	}
	if c.Gateway.Enabled {
		return "gateway"
	}
	return "resolver"
}

type SNI struct {
	HTTPS uint16 `yaml:"https_port"`
	HTTP  uint16 `yaml:"http_port"`
}

func (s SNI) Enabled() bool { return s.HTTPS != 0 }
func sniProfile(b []byte) bool {
	var hdr struct{ Mode string }
	return len(b) <= 1<<20 && yaml.Unmarshal(b, &hdr) == nil && hdr.Mode == "sni"
}

func (c *Config) validateSNI() error {
	if c.Web.AllowEdit || len(c.Egress) == 0 || len(c.Egress) > 32 || len(c.Rules) == 0 || len(c.Rules) > 256 || !c.SNI.Enabled() {
		return errors.New("SNI requires https_port, named exits and explicit domain rules, without Web editing")
	}
	ports := map[uint16]bool{5353: true}
	for _, p := range []uint16{c.SNI.HTTPS, c.SNI.HTTP, c.DNS.Port, c.DNS.Encrypted.DoTPort, c.DNS.Encrypted.DoHPort, c.Web.Listen.Port()} {
		if p == 0 {
			continue
		}
		if ports[p] {
			return fmt.Errorf("conflicting SNI, DNS or console port %d", p)
		}
		ports[p] = true
	}
	names := map[string]bool{}
	tunnel := false
	for _, e := range c.Egress {
		if names[e.Name] || !label.MatchString(e.Name) || !iface.MatchString(e.Interface) || e.Interface == "lo0" || e.Interface == "lo" {
			return fmt.Errorf("invalid SNI exit %q", e.Name)
		}
		tunnel = tunnel || IsTunnel(e.Interface)
		names[e.Name] = true
	}
	if c.HostFakeIP && (!tunnel || len(c.DNS.Resolvers) != 1 || c.DNS.Resolvers[0].Type != "system") {
		return errors.New("host_fake_ip requires a utun exit and only system DNS")
	}
	for i, r := range c.Rules {
		m := r.Match
		if !names[r.Egress] || !m.HasDomain() || m.Protocol != "" || m.CIDR != nil || m.Ports != nil || m.GeoIP != nil || !prefixes(m.Source) || m.Source != nil && len(m.Source) == 0 || len(m.Domain)+len(m.Suffix)+len(m.Source) > 256 {
			return fmt.Errorf("SNI rule %d must select explicit domains and optional source prefixes", i+1)
		}
		for _, group := range [][]string{m.Domain, m.Suffix} {
			for j, v := range group {
				v = Domain(v)
				if !validName(v) || !strings.Contains(v, ".") || net.ParseIP(v) != nil {
					return fmt.Errorf("invalid SNI domain %q", v)
				}
				group[j] = v
			}
		}
	}
	return nil
}
