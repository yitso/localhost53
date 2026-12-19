// Package netstack relays client connections through existing host sockets.
package netstack

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/yitso/localhost53/internal/config"
	"github.com/yitso/localhost53/internal/fakeip"
	"github.com/yitso/localhost53/internal/policy"
	"github.com/yitso/localhost53/internal/resolver"
)

const maxFlows = 256

type Gateway struct {
	dir     string
	manager *fakeip.Manager
	DNS     *resolver.Handler
	dial    func(context.Context, string, netip.AddrPort, string) (net.Conn, error)

	mu       sync.Mutex
	cfg      *config.Config
	bindings fakeip.State
	busy     map[netip.Addr]int
	stats    Stats
}

type journal struct {
	Bridge     *config.Bridge
	HostFakeIP bool
	Address    netip.Prefix
	Client     netip.Prefix
	Pool       config.Pool
	Exits      []config.Egress
	Leases     []fakeip.Lease
}

func identity(c *config.Config) journal {
	return journal{Bridge: c.Bridge, HostFakeIP: c.HostFakeIP, Address: c.Server.Address, Client: c.Server.Clients[0], Pool: c.DNS.VIP, Exits: c.Egress}
}

func New(c *config.Config, dir string) (*Gateway, error) {
	if !c.Userspace {
		return nil, errors.New("expected userspace mode")
	}
	g := &Gateway{dir: dir, cfg: c, busy: map[netip.Addr]int{}, dial: hostDial}
	b, err := os.ReadFile(filepath.Join(dir, "userspace.json"))
	if err == nil {
		var j journal
		if err = json.Unmarshal(b, &j); err != nil {
			return nil, err
		}
		if j.Pool.Enabled && j.Pool.Mode == "" {
			j.Pool.Mode = "lan"
		}
		leases := j.Leases
		j.Leases = nil
		if len(leases) > 0 && !reflect.DeepEqual(j, identity(c)) {
			return nil, errors.New("virtual subnet, client, pool or exits changed with outstanding VIP leases")
		}
		for _, l := range leases {
			if !c.DNS.VIP.Contains(l.VIP) || !validLease(c, l) || c.Server.Address.Contains(l.Real) {
				return nil, errors.New("invalid saved lease")
			}
		}
		g.bindings.Leases = leases
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	g.manager = fakeip.New(c, g.bindings, g)
	g.DNS = resolver.New(g.manager)
	return g, nil
}

func (g *Gateway) Snapshot() (*config.Config, fakeip.State, Stats) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.cfg, g.bindings, g.stats
}

func (g *Gateway) Sweep() error { return g.manager.Sweep() }

// Publish persists virtual leases before exposing them to new flows. Real-IP
// observations are deliberately volatile and never reserve an address.
func (g *Gateway) Publish(c *config.Config, state fakeip.State) error {
	if c.DNS.VIP.Enabled {
		for _, l := range state.Leases {
			if !validLease(c, l) {
				return errors.New("non-public VIP destination")
			}
		}
		j := identity(c)
		j.Leases = state.Leases
		f, err := os.CreateTemp(g.dir, ".leases-")
		if err != nil {
			return err
		}
		defer os.Remove(f.Name())
		err = json.NewEncoder(f).Encode(j)
		if err == nil {
			err = f.Sync()
		}
		if err = errors.Join(err, f.Close()); err != nil {
			return err
		}
		if err = os.Rename(f.Name(), filepath.Join(g.dir, "userspace.json")); err != nil {
			return err
		}
		d, err := os.Open(g.dir)
		if err != nil {
			return err
		}
		if err = errors.Join(d.Sync(), d.Close()); err != nil {
			return err
		}
	}
	g.mu.Lock()
	g.cfg, g.bindings = c, state
	g.mu.Unlock()
	return nil
}

func (g *Gateway) Active(ip netip.Addr) (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.busy[ip] > 0, nil
}

func Interface(device string) (int, error) {
	if device == "system" {
		return 0, nil
	}
	iface, err := net.InterfaceByName(device)
	if err != nil {
		return 0, err
	}
	if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
		return 0, fmt.Errorf("unavailable interface %s", device)
	}
	return iface.Index, nil
}

func device(c *config.Config, name string) string {
	for _, e := range c.Egress {
		if e.Name == name {
			return e.Interface
		}
	}
	return ""
}
func (g *Gateway) Available(name string) bool {
	g.mu.Lock()
	dev := device(g.cfg, name)
	g.mu.Unlock()
	_, err := Interface(dev)
	return err == nil
}

func (g *Gateway) lookup(src, dst netip.Addr, proto uint8, port uint16) (netip.Addr, string) {
	c := g.cfg
	if !c.Server.Allowed(src) || port == 0 {
		return netip.Addr{}, ""
	}
	now := time.Now()
	if c.DNS.VIP.Contains(dst) {
		for _, l := range g.bindings.Leases {
			if l.VIP != dst || !l.Retired.IsZero() || !l.Until.After(now) || !slices.Contains(l.Clients, src) {
				continue
			}
			for _, ch := range l.Choices {
				if (ch.Protocol == 0 || ch.Protocol == proto) && (len(ch.Ports) == 0 || slices.Contains(ch.Ports, port)) {
					return l.Real, device(c, ch.Egress)
				}
			}
		}
		// An unallocated, expired or unauthorized VIP must never hit the default.
		return netip.Addr{}, ""
	}
	if !c.Gateway.Enabled || c.Server.Address.Contains(dst) {
		return netip.Addr{}, ""
	}
	var names []string
	for _, o := range g.bindings.Seen {
		if o.Client == src && o.Real == dst && o.Until.After(now) {
			names = o.Names
			break
		}
	}
	return dst, device(c, policy.Select(c, src, dst, names, proto, port))
}

// Pin the lease under the same lock as lookup so reclamation cannot race a
// half-open connection. A session never re-evaluates policy midstream.
func (g *Gateway) reserve(src, dst netip.Addr, proto uint8, port uint16) (netip.AddrPort, string, func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	ip, dev := g.lookup(src, dst, proto, port)
	tunnel := g.cfg.HostFakeIP && g.cfg.DNS.VIP.Contains(dst) && synthetic(ip, dev)
	if dev == "" || (!public(ip) && !tunnel) || g.stats.Active >= maxFlows {
		g.stats.Denied++
		return netip.AddrPort{}, "", nil
	}
	g.stats.Active++
	g.busy[dst]++
	return netip.AddrPortFrom(ip, port), dev, func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.stats.Active--
		g.busy[dst]--
		if g.busy[dst] == 0 {
			delete(g.busy, dst)
		}
	}
}

var benchmarkRange = config.ProxySpace

func synthetic(ip netip.Addr, dev string) bool {
	return benchmarkRange.Contains(ip) && config.IsTunnel(dev)
}

func validLease(c *config.Config, l fakeip.Lease) bool {
	if public(l.Real) {
		return true
	}
	if !c.HostFakeIP || l.Domain == "" || len(l.Choices) == 0 {
		return false
	}
	for _, ch := range l.Choices {
		if !synthetic(l.Real, device(c, ch.Egress)) {
			return false
		}
	}
	return true
}

// Host proxy addresses may be reassigned independently of our lease journal.
// Never dial a stale address after a proxy restart or a DNS policy change.
func (g *Gateway) confirm(ctx context.Context, vip, ip netip.Addr) bool {
	_, state, _ := g.Snapshot()
	for _, l := range state.Leases {
		if l.VIP == vip && l.Real == ip && l.Retired.IsZero() && time.Now().Before(l.Until) {
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", l.Domain+".")
			return err == nil && slices.Contains(ips, ip)
		}
	}
	return false
}
func public(ip netip.Addr) bool {
	return config.ValidIP(ip) && !ip.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(ip) && !benchmarkRange.Contains(ip)
}
