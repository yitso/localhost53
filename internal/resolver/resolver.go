// Package resolver caches only upstream messages. Every synthesized answer
// must be admitted again, even on a cache hit.
package resolver

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/yitso/localhost53/internal/config"
	"github.com/yitso/localhost53/internal/fakeip"
	"github.com/yitso/localhost53/internal/policy"
)

type entry struct {
	at  time.Time
	msg *dns.Msg
	ttl uint32
}

type Handler struct {
	grants      map[grantKey]Grant
	manager     *fakeip.Manager
	cfg         *config.Config
	slots       chan struct{}
	mu          sync.Mutex
	cache       map[string]entry
	stats       counters
	generation  sync.RWMutex
	plan        *config.Config
	path        func(string) (Route, error)
	roots       *x509.CertPool
	discover    func(context.Context, string) []netip.AddrPort
	discoveryMu sync.Mutex
	links       map[string]discovery
	transports  map[endpoint]*transport
	health      map[string]Health
}

func New(m *fakeip.Manager) *Handler {
	c, _ := m.Snapshot()
	return newHandler(c, m)
}

func NewResolver(c *config.Config) *Handler { return newHandler(c, nil) }

func newHandler(c *config.Config, m *fakeip.Manager) *Handler {
	return &Handler{manager: m, cfg: c, plan: c, discover: discover, links: map[string]discovery{}, transports: map[endpoint]*transport{}, health: map[string]Health{}, slots: make(chan struct{}, c.DNS.Concurrency), cache: make(map[string]entry)}
}

func fail(w dns.ResponseWriter, q *dns.Msg, code int) {
	r := new(dns.Msg).SetRcode(q, code)
	r.RecursionAvailable = true
	_ = w.WriteMsg(r)
}

func (h *Handler) ServeDNS(w dns.ResponseWriter, q *dns.Msg) {
	host, _, err := net.SplitHostPort(w.RemoteAddr().String())
	src, e := netip.ParseAddr(host)
	if err != nil || e != nil || !h.cfg.Server.Allowed(src.Unmap()) {
		fail(w, q, dns.RcodeRefused)
		return
	}
	if q.Response || q.Opcode != dns.OpcodeQuery || len(q.Question) != 1 || q.Question[0].Qclass != dns.ClassINET || len(q.Answer)+len(q.Ns) > 0 || q.IsTsig() != nil {
		fail(w, q, dns.RcodeFormatError)
		return
	}
	if q.Question[0].Qtype == dns.TypeAXFR || q.Question[0].Qtype == dns.TypeIXFR || len(q.Extra) > 1 || len(q.Extra) == 1 && q.IsEdns0() == nil {
		fail(w, q, dns.RcodeRefused)
		return
	}
	h.count(query)
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		h.count(failure)
		fail(w, q, dns.RcodeServerFailure)
		return
	}
	size := dns.MinMsgSize
	if o := q.IsEdns0(); o != nil {
		if o.Version() != 0 {
			r := new(dns.Msg).SetRcode(q, dns.RcodeBadVers)
			r.SetEdns0(1232, false)
			_ = w.WriteMsg(r)
			return
		}
		size = max(size, min(1232, int(o.UDPSize())))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r, err := h.resolve(ctx, q, src.Unmap())
	if err != nil {
		h.count(failure)
		fail(w, q, dns.RcodeServerFailure)
		return
	}
	if r.Rcode == dns.RcodeServerFailure {
		h.count(failure)
	}
	// A proxy's private DNS mapping is meaningful only on this host.
	// Never give it to a LAN client, including for an unmatched name.
	if h.cfg.SNI.Enabled() || h.cfg.DNS.VIP.Enabled {
		for _, section := range [][]dns.RR{r.Answer, r.Ns, r.Extra} {
			for _, rr := range section {
				if a, ok := rr.(*dns.A); ok && config.ProxySpace.Contains(ip(a)) {
					h.count(failure)
					fail(w, q, dns.RcodeServerFailure)
					return
				}
			}
		}
	}
	r.Id = q.Id
	r.Question = q.Question
	r.Compress = true
	if strings.HasPrefix(w.RemoteAddr().Network(), "udp") {
		r.Truncate(size)
	}
	_ = w.WriteMsg(r)
}

func age(e entry, now time.Time) *dns.Msg {
	elapsed := uint32(now.Sub(e.at) / time.Second)
	if elapsed >= e.ttl {
		return nil
	}
	r := e.msg.Copy()
	reduceTTL(r, elapsed)
	return r
}

func reduceTTL(r *dns.Msg, elapsed uint32) {
	for _, section := range [][]dns.RR{r.Answer, r.Ns, r.Extra} {
		for _, rr := range section {
			if rr.Header().Rrtype != dns.TypeOPT {
				rr.Header().Ttl -= min(rr.Header().Ttl, elapsed)
			}
		}
	}
}

func (s session) lookup(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	req := new(dns.Msg).SetQuestion(q.Question[0].Name, q.Question[0].Qtype)
	req.RecursionDesired = q.RecursionDesired
	req.CheckingDisabled = q.CheckingDisabled
	req.AuthenticatedData = q.AuthenticatedData
	if opt := q.IsEdns0(); opt != nil {
		req.SetEdns0(1232, opt.Do())
	}
	req.Id = 0
	wire, err := req.Pack()
	if err != nil {
		return nil, err
	}
	req.Id = dns.Id()
	return s.query(ctx, req, string(wire), false)
}
func (h *Handler) cached(key string) *dns.Msg {
	h.mu.Lock()
	hit := h.cache[key]
	h.mu.Unlock()
	if r := age(hit, time.Now()); r != nil {
		h.count(cacheHit)
		return r
	}
	h.count(cacheMiss)
	return nil
}
func (h *Handler) remember(r *dns.Msg, key string) (*dns.Msg, error) {
	if opt := r.IsEdns0(); opt != nil {
		opt.Option = nil
		opt.SetUDPSize(1232)
	}
	ttl := uint32(3600)
	for _, section := range [][]dns.RR{r.Answer, r.Ns, r.Extra} {
		for _, rr := range section {
			if a, ok := rr.(*dns.A); ok && (h.cfg.DNS.VIP.Contains(ip(a)) || h.cfg.DNS.VIP.Enabled && !h.cfg.HostFakeIP && config.ProxySpace.Contains(ip(a))) {
				return nil, errors.New("upstream returned virtual address")
			}
			if rr.Header().Rrtype != dns.TypeOPT {
				ttl = min(ttl, rr.Header().Ttl)
			}
		}
	}
	if h.cfg.DNS.Cache > 0 && ttl > 0 && r.Rcode == dns.RcodeSuccess && len(r.Answer) > 0 && r.Len() <= 8192 {
		h.mu.Lock()
		if len(h.cache) >= h.cfg.DNS.Cache {
			for k := range h.cache {
				delete(h.cache, k)
				break
			}
		}
		h.cache[key] = entry{time.Now(), r.Copy(), ttl}
		h.mu.Unlock()
	}
	return r, nil
}

func ip(a *dns.A) netip.Addr { v, _ := netip.AddrFromSlice(a.A); return v.Unmap() }

func chain(r *dns.Msg) ([]string, error) {
	names := []string{config.Domain(r.Question[0].Name)}
	aliases := map[string]string{}
	for _, rr := range r.Answer {
		if x, ok := rr.(*dns.CNAME); ok {
			aliases[config.Domain(x.Hdr.Name)] = config.Domain(x.Target)
		}
	}
	for {
		next, ok := aliases[names[len(names)-1]]
		if !ok {
			return names, nil
		}
		if len(names) >= 16 {
			return nil, errors.New("CNAME chain too long")
		}
		names = append(names, next)
	}
}

func synthetic(r *dns.Msg, answers []dns.RR) {
	r.Answer = answers
	r.Ns = nil
	r.AuthenticatedData = false
	r.Authoritative = false
	opt := r.IsEdns0()
	r.Extra = nil
	if opt != nil {
		opt.SetDo(false)
		r.Extra = []dns.RR{opt}
	}
}

// Some upstreams stop at a CNAME. Resolve the rest with the same deadline
// and DNS flags so the policy still sees the original name and final IP.
func (h session) lookupChain(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	r, err := h.lookup(ctx, q)
	if err != nil || q.Question[0].Qtype != dns.TypeA || !q.RecursionDesired {
		return r, err
	}
	current := config.Domain(q.Question[0].Name)
	for r.Rcode == dns.RcodeSuccess {
		names, err := chain(r)
		if err != nil {
			return nil, err
		}
		last := names[len(names)-1]
		if last == current {
			break
		}
		for _, rr := range r.Answer {
			if _, ok := rr.(*dns.A); ok {
				return r, nil
			}
		}
		follow := q.Copy()
		follow.Question[0].Name = dns.Fqdn(last)
		tail, err := h.lookup(ctx, follow)
		if err != nil {
			return nil, err
		}
		r.Answer = append(r.Answer, tail.Answer...)
		r.Ns = tail.Ns
		r.Extra = tail.Extra
		r.Rcode = tail.Rcode
		r.AuthenticatedData = false
		r.Authoritative = false
		current = last
	}
	return r, nil
}

func (h *Handler) resolve(ctx context.Context, q *dns.Msg, src netip.Addr) (*dns.Msg, error) {
	h.generation.RLock()
	defer h.generation.RUnlock()
	name, _ := policy.DNS(h.plan, src, q.Question[0].Name)
	s := session{h, name}
	if h.plan.SNI.Enabled() {
		return s.singleIP(ctx, q, src)
	}
	if h.manager == nil {
		return s.lookup(ctx, q)
	}
	r, err := s.lookupChain(ctx, q)
	if err != nil || r.Rcode != dns.RcodeSuccess {
		return r, err
	}
	c, _ := h.manager.Snapshot()
	typ := q.Question[0].Qtype
	if c.DNS.VIP.Enabled && (typ == dns.TypeAAAA || typ == dns.TypeHTTPS || typ == dns.TypeSVCB || typ == dns.TypeANY) {
		a := q.Copy()
		a.Question[0].Qtype = dns.TypeA
		ar, err := s.lookupChain(ctx, a)
		if err != nil || ar.Rcode != dns.RcodeSuccess && ar.Rcode != dns.RcodeNameError {
			return nil, errors.New("could not classify address hints")
		}
		names, err := chain(ar)
		if err != nil {
			return nil, err
		}
		extra, err := chain(r)
		if err != nil {
			return nil, err
		}
		names = append(names, extra...)
		selected := false
		for _, rule := range c.Rules {
			if rule.Match.HasDomain() && policy.Matches(c, rule.Match, src, netip.Addr{}, names) {
				selected = true
			}
		}
		for _, rr := range ar.Answer {
			if x, ok := rr.(*dns.A); ok && len(policy.Resolve(c, src, ip(x), names)) > 0 {
				selected = true
			}
		}
		if selected {
			synthetic(r, nil)
		}
		return r, nil
	}
	if typ != dns.TypeA {
		return r, nil
	}
	names, err := chain(r)
	if err != nil {
		return nil, err
	}
	var asks []fakeip.Answer
	var records []*dns.A
	var keep []dns.RR
	for _, rr := range r.Answer {
		switch x := rr.(type) {
		case *dns.CNAME:
			keep = append(keep, x)
		case *dns.A:
			if config.Domain(x.Hdr.Name) != names[len(names)-1] || len(asks) >= 64 {
				return nil, fmt.Errorf("unexpected A record")
			}
			asks = append(asks, fakeip.Answer{Real: ip(x), Names: names, TTL: x.Hdr.Ttl})
			records = append(records, x)
			keep = append(keep, x)
		}
	}
	results, err := h.manager.Answers(src, asks)
	if err != nil {
		return nil, err
	}
	changed := false
	for i, v := range results {
		if v.Address != asks[i].Real {
			records[i].A = net.IP(v.Address.AsSlice())
			records[i].Hdr.Ttl = v.TTL
			changed = true
		}
	}
	if changed {
		// A cached alias must not outlive its selected terminal address.
		ttl := uint32(c.DNS.VIP.TTL)
		for _, v := range results {
			ttl = min(ttl, v.TTL)
		}
		for _, rr := range keep {
			if rr.Header().Rrtype == dns.TypeCNAME {
				rr.Header().Ttl = min(rr.Header().Ttl, ttl)
			}
		}
		synthetic(r, keep)
	}
	return r, nil
}
