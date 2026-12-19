// Package policy partially evaluates ordered rules for DNS and packet matches.
package policy

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/yitso/localhost53/internal/config"
)

type Choice struct {
	Protocol uint8
	Ports    []uint16
	Egress   string
}

func MatchName(m config.Match, names []string) bool {
	if !m.HasDomain() {
		return true
	}
	for _, d := range names {
		d = config.Domain(d)
		if slices.Contains(m.Domain, d) {
			return true
		}
		for _, suffix := range m.Suffix {
			if d == suffix || strings.HasSuffix(d, "."+suffix) {
				return true
			}
		}
	}
	return false
}

func contains(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func Matches(c *config.Config, m config.Match, src, dst netip.Addr, names []string) bool {
	if !MatchName(m, names) || len(m.Source) > 0 && !contains(m.Source, src) || len(m.CIDR) > 0 && !contains(m.CIDR, dst) {
		return false
	}
	for _, cc := range m.GeoIP {
		if contains(c.Geo[cc], dst) {
			return true
		}
	}
	return len(m.GeoIP) == 0
}

// Resolve defers transport conditions to the first packet. A pure transport
// rule alone cannot select a DNS answer.
func Resolve(c *config.Config, src, dst netip.Addr, names []string) []Choice {
	var out []Choice
	selected := false
	for _, r := range c.Rules {
		m := r.Match
		if !Matches(c, m, src, dst, names) {
			continue
		}
		out = append(out, Choice{m.Number(), m.Ports, r.Egress})
		selected = selected || m.HasDomain() || len(m.CIDR)+len(m.GeoIP) > 0 || m.Protocol == ""
		if m.Protocol == "" {
			break
		}
	}
	if !selected {
		return nil
	}
	return out
}

func Select(c *config.Config, src, dst netip.Addr, names []string, proto uint8, port uint16) string {
	name, _ := Trace(c, src, dst, names, proto, port)
	return name
}

// Trace reports the first matching one-based rule, or zero for the default.
func Trace(c *config.Config, src, dst netip.Addr, names []string, proto uint8, port uint16) (string, int) {
	for i, r := range c.Rules {
		m := r.Match
		if (m.Protocol == "" || m.Number() == proto) && (len(m.Ports) == 0 || slices.Contains(m.Ports, port)) && Matches(c, m, src, dst, names) {
			return r.Egress, i + 1
		}
	}
	return c.Gateway.Default, 0
}

// DNS selects before resolution. One client question, including its alias
// and address-hint follow-ups, stays on the same resolver policy.
func DNS(c *config.Config, client netip.Addr, name string) (string, int) {
	for i, r := range c.DNS.DNSRules {
		m := r.Match
		if (len(m.Source) == 0 || contains(m.Source, client)) && MatchName(config.Match{Domain: m.Domain, Suffix: m.Suffix}, []string{name}) {
			return r.Resolver, i + 1
		}
	}
	return c.DNS.DefaultResolver, 0
}
