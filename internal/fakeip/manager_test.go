package fakeip

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/yitso/localhost53/internal/config"
)

type mock struct{ active, fail bool }

func (b *mock) Publish(*config.Config, State) error {
	if b.fail {
		return errors.New("nft failure")
	}
	return nil
}

func (b *mock) Active(netip.Addr) (bool, error) { return b.active, nil }
func (b *mock) Available(string) bool           { return true }
func TestAdmission(t *testing.T) {
	c, err := config.Load("../../configs/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p := &c.DNS.VIP
	p.End = p.Start
	b := &mock{}
	m := New(c, State{}, b)
	now := time.Now()
	m.now = func() time.Time { return now }
	a := Answer{netip.MustParseAddr("198.51.100.2"), []string{"openai.com"}, 120}
	src := netip.MustParseAddr("192.168.50.100")
	admit := func(a Answer) error { _, err := m.Answers(src, []Answer{a}); return err }
	b.fail = true
	if admit(a) == nil || len(m.state.Leases) != 0 {
		t.Fatal("published on failure")
	}
	b.fail = false
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := admit(a); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if len(m.state.Leases) != 1 || m.state.Leases[0].Until != now.Add(360*time.Second) {
		t.Fatal(m.state)
	}
	other := a
	other.Real = a.Real.Next()
	if admit(other) == nil {
		t.Fatal("pool exhausted")
	}
	m = New(c, m.state, b)
	m.now = func() time.Time { return now }
	now = now.Add(359 * time.Second)
	if err := m.Sweep(); err != nil || !m.state.Leases[0].Retired.IsZero() {
		t.Fatal("early expiration")
	}
	now = now.Add(time.Minute)
	if err := m.Sweep(); err != nil {
		t.Fatal(err)
	}
	b.active = true
	now = now.Add(time.Minute)
	if err := m.Sweep(); err != nil || admit(other) == nil {
		t.Fatal("active lease reused")
	}
	b.active = false
	if err := m.Sweep(); err != nil || admit(other) != nil {
		t.Fatal("failed to reclaim")
	}
	next := *c
	next.Rules = nil
	b.fail = true
	if m.Reload(&next) == nil || m.c != c {
		t.Fatal("failed reload changed policy")
	}
	b.fail = false
	if err := m.Reload(&next); err != nil || m.c != &next {
		t.Fatal("reload", err)
	}
}
