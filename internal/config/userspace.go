package config

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"

	"go.yaml.in/yaml/v3"
)

var tunnelName = regexp.MustCompile("^utun[0-9]+$")

func IsTunnel(name string) bool { return tunnelName.MatchString(name) }

// ParseMac keeps the experimental Ethernet endpoint opt-in. Both profiles have
// strict schemas and neither accepts Linux host networking settings.
func ParseMac(b []byte) (*Config, error) {
	if len(b) > 1<<20 {
		return nil, errors.New("configuration exceeds 1 MiB")
	}
	var hdr struct{ Mode string }
	if err := yaml.Unmarshal(b, &hdr); err != nil {
		return nil, err
	}
	if hdr.Mode != "userspace" {
		return ParseResolver(b)
	}
	var raw struct {
		Mode       string
		Exclude    []netip.Prefix `yaml:"excluded_networks"`
		Bridge     *Bridge
		HostFakeIP bool `yaml:"host_fake_ip"`
		Server     struct {
			Address netip.Prefix
			Clients []netip.Prefix `yaml:"allowed_clients"`
		}
		DNS struct {
			DNSPolicy   `yaml:",inline"`
			VIP         Pool `yaml:"virtual_ip"`
			Concurrency int
			Cache       int `yaml:"cache_size"`
		}
		Egress  []struct{ Name, Interface string }
		Gateway Gateway
		Rules   []Rule
		Web     Web
		GeoFile string `yaml:"geo_file"`
	}
	raw.DNS.Concurrency, raw.DNS.Cache = 64, 1024
	raw.DNS.VIP = Pool{TTL: 60, Grace: 300}
	if err := decode(b, &raw); err != nil {
		return nil, err
	}
	if raw.Mode != "userspace" || raw.Web.AllowEdit {
		return nil, errors.New("userspace mode requires a read-only configuration file interface")
	}
	s, d := raw.Server, raw.DNS
	c := &Config{Userspace: true, Exclude: raw.Exclude, Bridge: raw.Bridge, HostFakeIP: raw.HostFakeIP, Web: raw.Web, Server: Server{Address: s.Address, LAN: "virtual", Clients: s.Clients},
		DNS:   DNS{Port: 53, Enabled: true, Concurrency: d.Concurrency, Cache: d.Cache, VIP: d.VIP, DNSPolicy: d.DNSPolicy},
		Rules: raw.Rules, Gateway: raw.Gateway, GeoFile: raw.GeoFile}
	if raw.Bridge != nil {
		if err := c.checkBridge(); err != nil {
			return nil, err
		}
	}
	hasTunnel := false
	for _, e := range raw.Egress {
		hasTunnel = hasTunnel || IsTunnel(e.Interface)
		c.Egress = append(c.Egress, Egress{Name: e.Name, Interface: e.Interface})
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	if !s.Address.Masked().Addr().IsPrivate() || !lastIP(s.Address).IsPrivate() || len(s.Clients) != 1 && raw.Bridge == nil {
		return nil, errors.New("userspace mode requires a private virtual subnet and one distinct /32 client outside the pool")
	}
	if raw.HostFakeIP && (!hasTunnel || !d.VIP.Enabled || len(d.Resolvers) != 1 || d.Resolvers[0].Type != "system") {
		return nil, errors.New("host_fake_ip requires a utun exit, a virtual pool and only the system DNS resolver")
	}
	for _, client := range s.Clients {
		if client.Bits() != 32 || !c.Server.Host(client.Addr()) || client.Addr() == s.Address.Addr() || d.VIP.Contains(client.Addr()) {
			return nil, errors.New("expected a distinct on-link /32 client outside the pool")
		}
	}
	for _, r := range d.Resolvers {
		if r.Egress != "" {
			return nil, fmt.Errorf("resolver %s: use interface instead of egress on macOS", r.Name)
		}
	}
	for _, r := range c.Rules {
		if p := r.Match.Number(); p != 0 && p != 6 && p != 17 {
			return nil, errors.New("only TCP and UDP can be relayed in userspace mode")
		}
	}
	return c, nil
}
