package config

import (
	"bytes"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

type Config struct {
	SNI          SNI            `yaml:"-"`
	Exclude      []netip.Prefix `yaml:"excluded_networks"`
	Bridge       *Bridge        `yaml:"-"`
	HostFakeIP   bool           `yaml:"-"`
	Userspace    bool           `yaml:"-"`
	ResolverOnly bool           `yaml:"-"`
	Web          Web
	Server       Server
	DNS          DNS
	Gateway      Gateway
	Egress       []Egress
	Rules        []Rule
	GeoFile      string                    `yaml:"geo_file"`
	Geo          map[string][]netip.Prefix `yaml:"-" json:"-"`
}

type Web struct {
	Listen      netip.AddrPort
	AllowReload bool `yaml:"allow_reload"`
	AllowEdit   bool `yaml:"allow_edit"`
}
type Server struct {
	LAN      string `yaml:"lan_interface"`
	Address  netip.Prefix
	Clients  []netip.Prefix `yaml:"allowed_clients"`
	Shift    int            `yaml:"mark_shift"`
	Priority int            `yaml:"rule_priority"`
}

type DNS struct {
	Port        uint16 `yaml:"-"`
	DNSPolicy   `yaml:",inline"`
	Encrypted   Encrypted
	Enabled     bool
	Concurrency int
	Cache       int  `yaml:"cache_size"`
	VIP         Pool `yaml:"virtual_ip"`
}

type Pool struct {
	Mode    string
	Enabled bool
	Start   netip.Addr `yaml:"pool_start"`
	End     netip.Addr `yaml:"pool_end"`
	TTL     int
	Grace   int
}

func (p Pool) Contains(a netip.Addr) bool {
	return p.Enabled && a.Is4() && !a.Less(p.Start) && !p.End.Less(a)
}

type Gateway struct {
	Enabled bool
	Default string `yaml:"default_egress"`
}

type Egress struct {
	Name, Interface string
	ID, Table       int
	Gateway, Source netip.Addr
	Direct          bool
	Probe           netip.AddrPort
	Fallback        string
}

type Rule struct {
	Match  Match
	Egress string
}

type Match struct {
	Domain       []string
	Suffix       []string `yaml:"domain_suffix"`
	CIDR, Source []netip.Prefix
	GeoIP        []string
	Protocol     string
	Ports        []uint16
}

func (m Match) HasDomain() bool { return len(m.Domain)+len(m.Suffix) > 0 }
func (m Match) Number() uint8 {
	switch m.Protocol {
	case "tcp":
		return 6
	case "udp":
		return 17
	case "icmp":
		return 1
	}
	n, _ := strconv.Atoi(m.Protocol)
	return uint8(n)
}

func (s Server) Mask() uint32         { return 255 << s.Shift }
func (s Server) Mark(e Egress) uint32 { return uint32(e.ID) << s.Shift }
func (s Server) Allowed(a netip.Addr) bool {
	for _, p := range s.Clients {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

func checkNode(n *yaml.Node) error {
	if n.Kind == yaml.AliasNode || n.Tag == "!!merge" || n.Tag == "!!float" || n.Tag == "!!null" {
		return fmt.Errorf("unsupported YAML value at line %d", n.Line)
	}
	for _, child := range n.Content {
		if err := checkNode(child); err != nil {
			return err
		}
	}
	return nil
}

func Parse(b []byte) (*Config, error) {
	if sniProfile(b) {
		return ParseResolver(b)
	}
	c := &Config{Server: Server{Shift: 16, Priority: 10530}, DNS: DNS{Concurrency: 64, Cache: 1024, VIP: Pool{TTL: 60, Grace: 300}}}
	if err := decode(b, c); err != nil {
		return nil, err
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return c, nil
}

func decode(b []byte, target any) error {
	if len(b) > 1<<20 {
		return fmt.Errorf("configuration exceeds 1 MiB")
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return err
	}
	if err := checkNode(&doc); err != nil {
		return err
	}
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if err := d.Decode(target); err != nil {
		return err
	}
	if d.Decode(new(any)) != io.EOF {
		return fmt.Errorf("expected one YAML document")
	}
	return nil
}

var iface = regexp.MustCompile("^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$")
var label = regexp.MustCompile("^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$")
var country = regexp.MustCompile("^[A-Z]{2}$")

func Domain(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }
func prefixes(ps []netip.Prefix) bool {
	for _, p := range ps {
		if !p.Addr().Is4() || p != p.Masked() {
			return false
		}
	}
	return true
}

func ValidIP(a netip.Addr) bool {
	return a.Is4() && a.IsGlobalUnicast() && a.As4()[0] != 0 && a.As4()[0] < 224
}

func (s Server) Host(a netip.Addr) bool {
	if !ValidIP(a) || !s.Address.Contains(a) || a == s.Address.Masked().Addr() {
		return false
	}
	b := a.Next()
	return s.Address.Contains(b)
}

func (w Web) validate() error {
	if (w.Listen.IsValid() && (w.Listen.Addr() != netip.MustParseAddr("127.0.0.1") || w.Listen.Port() < 1024)) || (w.AllowReload || w.AllowEdit) && !w.Listen.IsValid() {
		return fmt.Errorf("web.listen must be 127.0.0.1 with port 1024..65535 to enable the console")
	}
	return nil
}

func (c *Config) validate() error {
	if err := c.Web.validate(); err != nil {
		return err
	}
	s, d, p, g := c.Server, c.DNS, c.DNS.VIP, c.Gateway
	if !iface.MatchString(s.LAN) || s.LAN == "lo" || !s.Host(s.Address.Addr()) || s.Address.Bits() < 8 || len(s.Clients) == 0 || len(s.Clients) > 64 || !prefixes(s.Clients) {
		return fmt.Errorf("invalid LAN address, interface or allowed_clients")
	}
	for _, n := range s.Clients {
		if n.Bits() == 32 && p.Contains(n.Addr()) {
			return fmt.Errorf("pool contains an allowed client %s", n)
		}
		if n.Bits() < s.Address.Bits() || !s.Address.Contains(n.Addr()) {
			return fmt.Errorf("allowed_clients must be on LAN")
		}
	}
	if !c.Userspace && (s.Shift < 0 || s.Shift > 24 || s.Priority < 1 || s.Priority > 32000) {
		return fmt.Errorf("invalid mark_shift or rule_priority")
	}
	if !d.Enabled && !g.Enabled || d.Enabled && len(d.Upstream)+len(d.Resolvers) == 0 || len(d.Upstream) > 8 || d.Concurrency < 1 || d.Concurrency > 512 || d.Cache < 0 || d.Cache > 16384 {
		return fmt.Errorf("invalid mode, DNS limits or upstream count")
	}
	if p.TTL < 1 || p.TTL > 3600 || p.Grace < 30 || p.Grace > 86400 {
		return fmt.Errorf("invalid VIP ttl or grace")
	}
	if p.Enabled {
		if !d.Enabled || !p.validRange(c) {
			return fmt.Errorf("virtual_ip needs explicit mode lan (on-link) or routed (off-link private addresses and gateway enabled), and safe bounds")
		}
		for a, i := p.Start, 0; p.Contains(a); a, i = a.Next(), i+1 {
			if i >= 256 {
				return fmt.Errorf("pool exceeds 256 addresses")
			}
		}
	} else if p.Mode != "" || p.Start.IsValid() || p.End.IsValid() {
		return fmt.Errorf("pool configured but disabled")
	}
	if err := c.checkExclusions(); err != nil {
		return err
	}
	if d.Enabled && !p.Enabled && !g.Enabled {
		return fmt.Errorf("DNS-only mode requires an on-link VIP pool")
	}
	valid := func(a netip.Addr) bool { return ValidIP(a) && !p.Contains(a) && a != s.Address.Addr() }
	for _, u := range d.Upstream {
		if !valid(u.Addr()) || u.Port() == 0 {
			return fmt.Errorf("unsafe upstream %v", u)
		}
	}
	names := map[string]string{}
	ids, tables := map[int]bool{}, map[int]bool{}
	if len(c.Egress) == 0 || len(c.Egress) > 32 || len(c.Rules) > 256 {
		return fmt.Errorf("expected 1..32 egresses and <=256 rules")
	}
	for _, e := range c.Egress {
		_, dup := names[e.Name]
		if c.Userspace {
			if dup || !label.MatchString(e.Name) || !iface.MatchString(e.Interface) || e.Interface == "lo0" {
				return fmt.Errorf("invalid userspace egress %q", e.Name)
			}
			names[e.Name] = ""
			continue
		}
		if !label.MatchString(e.Name) || dup || !iface.MatchString(e.Interface) || e.Interface == "lo" || e.Table < 256 || e.Table > 2147483647 || tables[e.Table] || e.ID < 1 || e.ID > 255 || ids[e.ID] {
			return fmt.Errorf("invalid or duplicate egress name, interface, table or id: %q", e.Name)
		}
		if e.Gateway.IsValid() && (!valid(e.Gateway) || e.Direct || e.Gateway == e.Source || e.Interface == s.LAN && !s.Host(e.Gateway)) || e.Direct && e.Interface == s.LAN || e.Source.IsValid() && (!ValidIP(e.Source) || p.Contains(e.Source)) || e.Probe.IsValid() && (!valid(e.Probe.Addr()) || e.Probe.Port() == 0) {
			return fmt.Errorf("invalid next hop, source or probe for %s", e.Name)
		}
		names[e.Name] = e.Fallback
		ids[e.ID] = true
		tables[e.Table] = true
	}
	for name := range names {
		for n, i := name, 0; n != ""; n, i = names[n], i+1 {
			if _, ok := names[n]; !ok || i >= len(names) {
				return fmt.Errorf("unknown or cyclic fallback: %s", name)
			}
		}
	}
	if _, ok := names[g.Default]; g.Enabled != ok || !g.Enabled && g.Default != "" {
		return fmt.Errorf("invalid default_egress")
	}
	if err := c.validateDNS(names); err != nil {
		return err
	}
	if c.GeoFile != "" {
		b, err := os.ReadFile(c.GeoFile)
		if err != nil {
			return err
		}
		c.Geo = map[string][]netip.Prefix{}
		for i, row := range strings.Split(string(b), "\n") {
			f := strings.Fields(row)
			if len(f) == 0 || strings.HasPrefix(f[0], "#") {
				continue
			}
			pr, err := netip.ParsePrefix(f[0])
			if i >= 200000 || len(f) != 2 || err != nil || !prefixes([]netip.Prefix{pr}) || !country.MatchString(f[1]) {
				return fmt.Errorf("invalid GeoIP row %d", i+1)
			}
			c.Geo[f[1]] = append(c.Geo[f[1]], pr)
		}
	}
	for i, r := range c.Rules {
		m := r.Match
		bad := fmt.Errorf("invalid rule %d", i+1)
		if _, ok := names[r.Egress]; !ok || !prefixes(m.Source) || !prefixes(m.CIDR) || m.HasDomain() && !d.Enabled {
			return bad
		}
		if len(m.Domain)+len(m.Suffix)+len(m.Source)+len(m.CIDR)+len(m.GeoIP)+len(m.Ports) > 256 {
			return bad
		}
		if (m.Source != nil && len(m.Source) == 0) || (m.CIDR != nil && len(m.CIDR) == 0) || (m.GeoIP != nil && len(m.GeoIP) == 0) || (m.Domain != nil && len(m.Domain) == 0) || (m.Suffix != nil && len(m.Suffix) == 0) || (m.Ports != nil && len(m.Ports) == 0) {
			return bad
		}
		if !m.HasDomain() && len(m.Source)+len(m.CIDR)+len(m.GeoIP) == 0 && m.Protocol == "" && i != len(c.Rules)-1 {
			return fmt.Errorf("unconditional rule must be last")
		}
		for _, cc := range m.GeoIP {
			if len(c.Geo[cc]) == 0 {
				return fmt.Errorf("missing GeoIP data for %s", cc)
			}
		}
		for _, ds := range [][]string{m.Domain, m.Suffix} {
			for j, x := range ds {
				ds[j] = Domain(x)
				if len(ds[j]) > 253 {
					return bad
				}
				for _, l := range strings.Split(ds[j], ".") {
					if !label.MatchString(l) {
						return bad
					}
				}
			}
		}
		if m.Protocol != "" && m.Protocol != "tcp" && m.Protocol != "udp" && m.Protocol != "icmp" && (m.Number() == 0 || strconv.Itoa(int(m.Number())) != m.Protocol) {
			return bad
		}
		seen := map[uint16]bool{}
		for _, port := range m.Ports {
			if seen[port] {
				return bad
			}
			seen[port] = true
		}
		if len(m.Ports) > 0 && (m.Number() != 6 && m.Number() != 17 || slices.Contains(m.Ports, 0)) {
			return bad
		}
	}
	return nil
}
