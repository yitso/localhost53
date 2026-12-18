package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

type DNSPolicy struct {
	Upstream        []netip.AddrPort `yaml:"upstream,omitempty"`
	Resolvers       []Resolver       `yaml:"resolvers,omitempty"`
	DefaultResolver string           `yaml:"default_resolver,omitempty"`
	DNSRules        []DNSRule        `yaml:"rules,omitempty"`
}
type Resolver struct {
	Name, Type string
	Address    netip.AddrPort `yaml:"address,omitempty"`
	URL        string         `yaml:"url,omitempty"`
	Bootstrap  []netip.Addr   `yaml:"bootstrap,omitempty"`
	ServerName string         `yaml:"server_name,omitempty"`
	Interface  string         `yaml:"interface,omitempty"`
	Egress     string         `yaml:"egress,omitempty"`
	Fallback   string         `yaml:"fallback,omitempty"`
	Probe      string         `yaml:"probe,omitempty"`
}
type DNSRule struct {
	Match    DNSMatch
	Resolver string
}
type DNSMatch struct {
	Domain []string       `yaml:"domain,omitempty"`
	Suffix []string       `yaml:"domain_suffix,omitempty"`
	Source []netip.Prefix `yaml:"source,omitempty"`
}
type Encrypted struct {
	DoTPort     uint16 `yaml:"dot_port"`
	DoHPort     uint16 `yaml:"doh_port"`
	Certificate string
	PrivateKey  string `yaml:"private_key"`
}

func validName(name string) bool {
	if len(name) > 253 || name == "" {
		return false
	}
	for _, l := range strings.Split(name, ".") {
		if !label.MatchString(l) {
			return false
		}
	}
	return true
}
func (c *Config) SafeUpstream(a netip.Addr) bool {
	if !ValidIP(a) || a == c.Server.Address.Addr() || c.DNS.VIP.Contains(a) {
		return false
	}
	for _, e := range c.Egress {
		if e.Source == a {
			return false
		}
	}
	return true
}
func (c *Config) validateDNS(exits map[string]string) error {
	d := c.DNS
	tls := d.Encrypted
	if tls != (Encrypted{}) && (!d.Enabled || tls.Certificate == "" || tls.PrivateKey == "" || tls.DoTPort == tls.DoHPort || tls.DoTPort == 53 || tls.DoHPort == 53) {
		return fmt.Errorf("encrypted DNS requires a certificate, private key and distinct listener ports")
	}
	if len(d.Resolvers) == 0 {
		if d.DefaultResolver != "" || len(d.DNSRules) > 0 {
			return fmt.Errorf("DNS policy requires named resolvers")
		}
		return nil
	}
	if !d.Enabled || len(d.Upstream) > 0 || len(d.Resolvers) > 32 || len(d.DNSRules) > 256 {
		return fmt.Errorf("use either upstream or up to 32 named resolvers and 256 DNS rules")
	}
	names := map[string]string{}
	for _, r := range d.Resolvers {
		bad := fmt.Errorf("invalid %s resolver %q", r.Type, r.Name)
		if _, ok := names[r.Name]; ok || !label.MatchString(r.Name) {
			return bad
		}
		names[r.Name] = r.Fallback
		if _, ok := exits[r.Egress]; r.Egress != "" && !ok {
			return fmt.Errorf("%s: unknown DNS egress %q", r.Name, r.Egress)
		}
		if r.Probe != "" && !validName(Domain(r.Probe)) {
			return bad
		}
		if r.Type != "interface" && r.Interface != "" {
			if (!c.ResolverOnly && !c.Userspace) || r.Type == "system" || !iface.MatchString(r.Interface) {
				return bad
			}
		}
		if r.Type != "doh" && (r.URL != "" || len(r.Bootstrap) > 0) || r.Type != "dot" && r.Type != "doq" && r.ServerName != "" {
			return bad
		}
		switch r.Type {
		case "udp", "tcp", "dot", "doq":
			if !c.safeEndpoint(r.Address) {
				return bad
			}
			if (r.Type == "dot" || r.Type == "doq") && (!validName(Domain(r.ServerName)) || strings.Contains(r.ServerName, "_")) {
				return bad
			}
		case "doh":
			u, err := url.Parse(r.URL)
			if err != nil || u.Scheme != "https" || !validName(Domain(u.Hostname())) || strings.Contains(u.Hostname(), "_") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path == "" || r.Address.IsValid() || len(r.Bootstrap) == 0 || len(r.Bootstrap) > 8 || len(r.URL) > 1024 {
				return bad
			}
			if u.Port() != "" {
				port, err := strconv.ParseUint(u.Port(), 10, 16)
				if err != nil || port == 0 {
					return bad
				}
			}
			for _, ip := range r.Bootstrap {
				if !c.SafeUpstream(ip) {
					return bad
				}
			}
		case "system", "interface":
			if r.Address.IsValid() || r.Type == "interface" && (!iface.MatchString(r.Interface) || r.Interface == "lo") {
				return bad
			}
		default:
			return bad
		}
	}
	if _, ok := names[d.DefaultResolver]; !ok {
		return fmt.Errorf("unknown default_resolver %q", d.DefaultResolver)
	}
	for name := range names {
		for n, i := name, 0; n != ""; n, i = names[n], i+1 {
			if _, ok := names[n]; !ok || i >= len(names) {
				return fmt.Errorf("unknown or cyclic DNS fallback for %s", name)
			}
		}
	}
	for i, r := range d.DNSRules {
		m := r.Match
		bad := fmt.Errorf("invalid DNS rule %d", i+1)
		count := len(m.Source) + len(m.Domain) + len(m.Suffix)
		if _, ok := names[r.Resolver]; !ok || count == 0 || count > 256 || !prefixes(m.Source) || m.Domain != nil && len(m.Domain) == 0 || m.Suffix != nil && len(m.Suffix) == 0 || m.Source != nil && len(m.Source) == 0 {
			return bad
		}
		for _, ns := range [][]string{m.Domain, m.Suffix} {
			for j, x := range ns {
				ns[j] = Domain(x)
				if !validName(ns[j]) {
					return bad
				}
			}
		}
	}
	return nil
}
