// Package fakeip serializes admission, persistence, and kernel publication.
package fakeip

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/yitso/localhost53/internal/config"
	"github.com/yitso/localhost53/internal/policy"
)

type Lease struct {
	VIP, Real netip.Addr
	Domain    string
	Clients   []netip.Addr
	Choices   []policy.Choice
	Until     time.Time
	Retired   time.Time
}

type Observation struct {
	Client, Real netip.Addr
	Names        []string
	Until        time.Time
}

type State struct {
	Leases []Lease
	Seen   []Observation
}

type Answer struct {
	Real  netip.Addr
	Names []string
	TTL   uint32
}

type Result struct {
	Address netip.Addr
	TTL     uint32
}

type Backend interface {
	Publish(*config.Config, State) error
	Active(netip.Addr) (bool, error)
	Available(string) bool
}

type Manager struct {
	mu      sync.Mutex
	c       *config.Config
	state   State
	backend Backend
	now     func() time.Time
}

func New(c *config.Config, s State, b Backend) *Manager {
	return &Manager{c: c, state: s, backend: b, now: time.Now}
}

func (m *Manager) Snapshot() (*config.Config, State) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.c, m.state
}

func (m *Manager) Reload(c *config.Config) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := Reloadable(m.c, c); err != nil {
		return err
	}
	if err := m.backend.Publish(c, m.state); err != nil {
		return err
	}
	m.c = c
	return nil
}
func Reloadable(prev, c *config.Config) error {
	old, newConfig := *prev, *c
	old.DNS.DNSPolicy, newConfig.DNS.DNSPolicy = config.DNSPolicy{}, config.DNSPolicy{}
	old.Rules, old.Geo, old.GeoFile, old.Gateway.Default = nil, nil, "", ""
	newConfig.Rules, newConfig.Geo, newConfig.GeoFile, newConfig.Gateway.Default = nil, nil, "", ""
	if !reflect.DeepEqual(old, newConfig) {
		return errors.New("only DNS policy, traffic rules, GeoIP and default egress are reloadable")
	}
	return nil
}

func (s State) clone() State { return State{slices.Clone(s.Leases), slices.Clone(s.Seen)} }
func (s *State) allocate(p config.Pool, l Lease) (netip.Addr, error) {
	used := map[netip.Addr]bool{}
	for i, old := range s.Leases {
		used[old.VIP] = true
		if old.Domain == l.Domain && old.Real == l.Real && reflect.DeepEqual(old.Choices, l.Choices) {
			if !slices.Contains(old.Clients, l.Clients[0]) {
				if len(old.Clients) >= 256 {
					return netip.Addr{}, errors.New("too many clients for this virtual IP")
				}
				s.Leases[i].Clients = append(slices.Clone(old.Clients), l.Clients[0])
			}
			if l.Until.After(old.Until) {
				s.Leases[i].Until = l.Until
			}
			s.Leases[i].Retired = time.Time{}
			return old.VIP, nil
		}
	}
	for a := p.Start; p.Contains(a); a = a.Next() {
		if !used[a] {
			l.VIP = a
			s.Leases = append(s.Leases, l)
			return a, nil
		}
	}
	return netip.Addr{}, errors.New("virtual address pool exhausted")
}

// An IP shared by multiple names has no trustworthy reverse association.
func (s *State) observe(o Observation, now time.Time) error {
	for i, old := range s.Seen {
		if old.Client == o.Client && old.Real == o.Real {
			if !slices.Equal(old.Names, o.Names) && old.Until.After(now) {
				o.Names = nil
			}
			if old.Until.After(o.Until) {
				o.Until = old.Until
			}
			s.Seen[i] = o
			return nil
		}
	}
	if len(s.Seen) >= 1024 {
		return errors.New("DNS association limit reached")
	}
	s.Seen = append(s.Seen, o)
	return nil
}

func (m *Manager) Answers(src netip.Addr, answers []Answer) ([]Result, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.c
	p := c.DNS.VIP
	s := m.state.clone()
	now := m.now()
	out := make([]Result, len(answers))
	for i, a := range answers {
		if !a.Real.Is4() || p.Contains(a.Real) || len(a.Names) == 0 {
			return nil, errors.New("invalid DNS destination")
		}
		out[i] = Result{a.Real, a.TTL}
		choices := policy.Resolve(c, src, a.Real, a.Names)
		if p.Enabled && len(choices) > 0 {
			if !config.ValidIP(a.Real) || c.Server.Address.Contains(a.Real) {
				return nil, errors.New("unsafe VIP destination")
			}
			for _, ch := range choices {
				if !m.backend.Available(ch.Egress) {
					return nil, fmt.Errorf("egress %s unavailable", ch.Egress)
				}
			}
			ttl := min(a.TTL, uint32(p.TTL))
			vip, err := s.allocate(p, Lease{Real: a.Real, Clients: []netip.Addr{src}, Domain: a.Names[0], Choices: choices, Until: now.Add(time.Duration(int(ttl)+p.Grace) * time.Second)})
			if err != nil {
				return nil, err
			}
			out[i] = Result{vip, ttl}
		} else if c.Gateway.Enabled && !p.Enabled && config.ValidIP(a.Real) {
			if err := s.observe(Observation{src, a.Real, a.Names, now.Add(time.Duration(min(a.TTL, 3600)) * time.Second)}, now); err != nil {
				return nil, err
			}
		}
	}
	if !reflect.DeepEqual(m.state, s) {
		if err := m.backend.Publish(c, s); err != nil {
			return nil, err
		}
		m.state = s
	}
	return out, nil
}

// First withdraw new admissions. Only reclaim after a separate grace period
// and a successful conntrack dump with no matching original destination.
func (m *Manager) Sweep() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	s := m.state.clone()
	s.Seen = slices.DeleteFunc(s.Seen, func(o Observation) bool { return !now.Before(o.Until) })
	for i := len(s.Leases) - 1; i >= 0; i-- {
		l := &s.Leases[i]
		if now.Before(l.Until) {
			continue
		}
		if l.Retired.IsZero() {
			l.Retired = now
			continue
		}
		if now.Sub(l.Retired) < 30*time.Second {
			continue
		}
		active, err := m.backend.Active(l.VIP)
		if err != nil {
			return err
		}
		if !active {
			s.Leases = slices.Delete(s.Leases, i, i+1)
		}
	}
	if reflect.DeepEqual(m.state, s) {
		return nil
	}
	if err := m.backend.Publish(m.c, s); err != nil {
		return err
	}
	m.state = s
	return nil
}
