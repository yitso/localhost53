package resolver

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	"github.com/miekg/dns"
	"github.com/yitso/localhost53/internal/config"
	"github.com/yitso/localhost53/internal/policy"
)

type grantKey struct {
	client netip.Addr
	name   string
}
type Grant struct {
	Target netip.Addr
	Device string
	Until  time.Time
}

// Only a recent A answer to this exact client can authorize a name. Never
// resolve an arbitrary name supplied by a TCP peer. Reload revokes all grants.
func (h *Handler) Grant(src netip.Addr, name string) (Grant, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	g, ok := h.grants[grantKey{src, config.Domain(name)}]
	return g, ok && time.Now().Before(g.Until)
}

func relayable(ip netip.Addr, c *config.Config, dev string) bool {
	if config.ProxySpace.Contains(ip) {
		return c.HostFakeIP && config.IsTunnel(dev)
	}
	return config.ValidIP(ip) && !ip.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(ip) && !c.Server.Address.Contains(ip)
}

func (s session) singleIP(ctx context.Context, q *dns.Msg, src netip.Addr) (*dns.Msg, error) {
	c := s.plan
	question := q.Question[0]
	name := config.Domain(question.Name)
	exit := policy.Select(c, src, netip.Addr{}, []string{name}, 6, 443)
	if exit == "" {
		return s.lookup(ctx, q)
	}
	dev := ""
	for _, e := range c.Egress {
		if e.Name == exit {
			dev = e.Interface
		}
	}
	if dev != "system" {
		link, err := net.InterfaceByName(dev)
		if err != nil || link.Flags&net.FlagUp == 0 || link.Flags&net.FlagLoopback != 0 {
			return nil, errors.New("SNI exit unavailable")
		}
	}
	switch question.Qtype {
	case dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB, dns.TypeANY, dns.TypeCNAME:
		r := new(dns.Msg).SetReply(q)
		r.RecursionAvailable = true
		synthetic(r, nil)
		return r, nil
	case dns.TypeA:
	default:
		return s.lookup(ctx, q)
	}
	r, err := s.lookupChain(ctx, q)
	if err != nil || r.Rcode != dns.RcodeSuccess {
		return r, err
	}
	names, err := chain(r)
	if err != nil {
		return nil, err
	}
	ttl := uint32(60)
	var target netip.Addr
	for _, rr := range r.Answer {
		ttl = min(ttl, rr.Header().Ttl)
		if a, ok := rr.(*dns.A); ok {
			if config.Domain(a.Hdr.Name) != names[len(names)-1] || !relayable(ip(a), c, dev) {
				return nil, errors.New("unsafe SNI address")
			}
			if !target.IsValid() {
				target = ip(a)
			}
		}
	}
	if !target.IsValid() {
		synthetic(r, nil)
		return r, nil
	}
	key := grantKey{src, name}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.grants == nil {
		s.grants = make(map[grantKey]Grant)
	}
	now := time.Now()
	if len(s.grants) >= 4096 {
		for k, v := range s.grants {
			if !now.Before(v.Until) {
				delete(s.grants, k)
			}
		}
		if _, ok := s.grants[key]; !ok && len(s.grants) >= 4096 {
			return nil, errors.New("SNI grant limit")
		}
	}
	s.grants[key] = Grant{Target: target, Device: dev, Until: now.Add(time.Duration(ttl+5) * time.Second)}
	a := &dns.A{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: net.IP(c.Server.Address.Addr().AsSlice())}
	synthetic(r, []dns.RR{a})
	return r, nil
}
