package config

import (
	"fmt"
	"net/netip"
)

// Decode the native DNS profile separately. A gateway file must never start
// with its forwarding rules silently discarded, even after a Web edit.
func ParseResolver(b []byte) (*Config, error) {
	var raw struct {
		Mode       string
		SNI        *SNI
		HostFakeIP bool `yaml:"host_fake_ip"`
		Egress     []struct{ Name, Interface string }
		Rules      []Rule
		Web        Web
		Server     struct {
			LAN     string `yaml:"lan_interface"`
			Address netip.Prefix
			Clients []netip.Prefix `yaml:"allowed_clients"`
		}
		DNS struct {
			DNSPolicy   `yaml:",inline"`
			Encrypted   Encrypted
			Port        uint16
			Concurrency int
			Cache       int `yaml:"cache_size"`
		}
	}
	raw.DNS.Port, raw.DNS.Concurrency, raw.DNS.Cache = 1053, 64, 1024
	if err := decode(b, &raw); err != nil {
		return nil, fmt.Errorf("invalid native DNS or SNI profile: %w", err)
	}
	if raw.Mode == "sni" {
		if raw.SNI == nil {
			return nil, fmt.Errorf("missing sni listener")
		}
	} else if raw.Mode != "resolver" || raw.SNI != nil || raw.HostFakeIP || raw.Egress != nil || raw.Rules != nil {
		return nil, fmt.Errorf("macOS requires mode: resolver")
	}
	if err := raw.Web.validate(); err != nil {
		return nil, err
	}
	s, d := raw.Server, raw.DNS
	local := netip.MustParsePrefix("127.0.0.1/32")
	srv := Server{LAN: s.LAN, Address: s.Address, Clients: s.Clients}
	if s.LAN == "lo0" || s.LAN == "lo" && raw.Mode == "sni" {
		if s.Address != local || len(s.Clients) != 1 || s.Clients[0] != local {
			return nil, fmt.Errorf("lo0 requires 127.0.0.1/32 for both address and allowed_clients")
		}
	} else if !iface.MatchString(s.LAN) || !srv.Host(s.Address.Addr()) || !s.Address.Masked().Addr().IsPrivate() || !lastIP(s.Address).IsPrivate() || s.Address.Bits() < 8 || len(s.Clients) == 0 || len(s.Clients) > 64 || !prefixes(s.Clients) {
		return nil, fmt.Errorf("use lo0 or an existing private IPv4 LAN address and explicit clients")
	}
	for _, p := range s.Clients {
		if p.Bits() < s.Address.Bits() || !s.Address.Contains(p.Addr()) {
			return nil, fmt.Errorf("allowed clients must be on the configured private LAN")
		}
	}
	if d.Port == 0 || d.Port == 5353 || d.Port == d.Encrypted.DoTPort || d.Port == d.Encrypted.DoHPort || d.Encrypted.DoTPort == 5353 || d.Encrypted.DoHPort == 5353 {
		return nil, fmt.Errorf("use distinct nonzero DNS ports, avoiding mDNS port 5353")
	}
	if w := raw.Web.Listen; w.IsValid() && s.LAN == "lo0" && (w.Port() == d.Port || w.Port() == d.Encrypted.DoTPort || w.Port() == d.Encrypted.DoHPort) {
		return nil, fmt.Errorf("Web and DNS ports collide")
	}
	if d.Concurrency < 1 || d.Concurrency > 512 || d.Cache < 0 || d.Cache > 16384 || len(d.Upstream) > 8 || len(d.Resolvers)+len(d.Upstream) == 0 {
		return nil, fmt.Errorf("invalid resolver limits or missing upstream")
	}
	c := &Config{ResolverOnly: true, Server: srv, Web: raw.Web, DNS: DNS{Enabled: true, Port: d.Port, Concurrency: d.Concurrency, Cache: d.Cache, Encrypted: d.Encrypted, DNSPolicy: d.DNSPolicy}}
	if raw.SNI != nil {
		c.SNI = *raw.SNI
		c.HostFakeIP = raw.HostFakeIP
		c.Rules = raw.Rules
		for _, e := range raw.Egress {
			c.Egress = append(c.Egress, Egress{Name: e.Name, Interface: e.Interface})
		}
		if err := c.validateSNI(); err != nil {
			return nil, err
		}
	}
	for _, a := range d.Upstream {
		if !c.safeEndpoint(a) {
			return nil, fmt.Errorf("unsafe upstream %s", a)
		}
	}
	if err := c.validateDNS(nil); err != nil {
		return nil, err
	}
	if c.SNI.Enabled() {
		c.ResolverOnly = false
	}
	return c, nil
}

func lastIP(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	for i := p.Bits(); i < 32; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	return netip.AddrFrom4(b)
}

func (c *Config) safeEndpoint(a netip.AddrPort) bool {
	if !a.IsValid() || a.Port() == 0 {
		return false
	}
	// An explicit high-port local resolver is safe on an isolated virtual link
	// or in the loopback profile.
	// Discovery never uses this exception.
	if c.ResolverOnly && (c.Server.LAN == "lo0" || c.Server.LAN == "lo") && a.Addr() == c.Server.Address.Addr() || c.Userspace && a.Addr() == netip.MustParseAddr("127.0.0.1") {
		port := a.Port()
		return port >= 1024 && port != 5353 && port != c.DNS.Port && port != c.DNS.Encrypted.DoTPort && port != c.DNS.Encrypted.DoHPort && port != c.Web.Listen.Port() && port != c.SNI.HTTPS && port != c.SNI.HTTP
	}
	return c.SafeUpstream(a.Addr())
}
