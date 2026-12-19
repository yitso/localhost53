package resolver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/yitso/localhost53/internal/config"
	"github.com/yitso/localhost53/internal/fakeip"
)

type session struct {
	*Handler
	selected string
}
type discovery struct {
	until     time.Time
	addresses []netip.AddrPort
}
type Health struct {
	Last              time.Time
	Endpoint          string
	LatencyMS         int64
	Success, Failures uint64
	Error             string
}

func (h *Handler) Config() *config.Config {
	h.generation.RLock()
	defer h.generation.RUnlock()
	return h.plan
}

// SetRoute supplies a live route lookup. Set it before serving requests.
func (h *Handler) SetRoute(f func(string) (Route, error)) { h.path = f }

// Reload drains old questions before swapping both policy layers. Old
// connections and answers cannot be reused after changing an upstream.
func (h *Handler) Reload(c *config.Config) error {
	h.generation.Lock()
	defer h.generation.Unlock()
	if h.manager == nil {
		if err := fakeip.Reloadable(h.plan, c); err != nil {
			return err
		}
	} else if err := h.manager.Reload(c); err != nil {
		return err
	}
	h.reset()
	h.plan = c
	return nil
}
func (h *Handler) Close() {
	h.generation.Lock()
	defer h.generation.Unlock()
	h.reset()
}
func (h *Handler) reset() {
	for _, t := range h.transports {
		t.close()
	}
	clear(h.transports)
	clear(h.links)
	h.mu.Lock()
	clear(h.health)
	clear(h.grants)
	clear(h.cache)
	h.mu.Unlock()
}
func (h *Handler) Health() map[string]Health {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[string]Health{}
	for name, status := range h.health {
		out[name] = status
	}
	return out
}
func (h *Handler) record(name, addr string, start time.Time, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	status := h.health[name]
	status.Endpoint = addr
	status.Last = time.Now()
	status.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		status.Failures++
		status.Error = err.Error()
	} else {
		status.Success++
		status.Error = ""
	}
	h.health[name] = status
}
func (h *Handler) client(ep endpoint, r config.Resolver) *transport {
	h.mu.Lock()
	defer h.mu.Unlock()
	if t := h.transports[ep]; t != nil {
		return t
	}
	t := newTransport(ep, r, h.roots)
	if len(h.transports) >= 256 {
		for k, old := range h.transports {
			delete(h.transports, k)
			old.close()
			break
		}
	}
	h.transports[ep] = t
	return t
}
func (h *Handler) addresses(ctx context.Context, r config.Resolver) []netip.AddrPort {
	switch r.Type {
	case "doh":
		u, _ := url.Parse(r.URL)
		port := 443
		if u.Port() != "" {
			port, _ = strconv.Atoi(u.Port())
		}
		var out []netip.AddrPort
		for _, ip := range r.Bootstrap {
			out = append(out, netip.AddrPortFrom(ip, uint16(port)))
		}
		return out
	case "system", "interface":
		h.discoveryMu.Lock()
		defer h.discoveryMu.Unlock()
		if cached := h.links[r.Interface]; time.Now().Before(cached.until) {
			return cached.addresses
		}
		ctx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		local, err := net.InterfaceAddrs()
		if err != nil {
			return nil
		}
		var out []netip.AddrPort
	next:
		for _, a := range h.discover(ctx, r.Interface) {
			if !h.plan.SafeUpstream(a.Addr()) || a.Port() == 0 {
				continue
			}
			for _, item := range local {
				if n, ok := item.(*net.IPNet); ok && n.IP.Equal(a.Addr().AsSlice()) {
					continue next
				}
			}
			out = append(out, a)
			if len(out) >= 8 {
				break
			}
		}
		h.links[r.Interface] = discovery{time.Now().Add(5 * time.Second), out}
		return out
	}
	return []netip.AddrPort{r.Address}
}

func (s session) chain() []config.Resolver {
	d := s.plan.DNS
	var out []config.Resolver
	if s.selected == "" {
		for _, up := range d.Upstream {
			out = append(out, config.Resolver{Name: up.String(), Type: "udp", Address: up})
		}
		return out
	}
	for name := s.selected; name != ""; {
		next := ""
		for _, r := range d.Resolvers {
			if r.Name == name {
				out = append(out, r)
				next = r.Fallback
				break
			}
		}
		name = next
	}
	return out
}
func validResponse(r, q *dns.Msg) bool {
	return r != nil && r.Id == q.Id && r.Response && !r.Truncated && r.Opcode == dns.OpcodeQuery && len(r.Question) == 1 && r.Question[0].Qtype == q.Question[0].Qtype && r.Question[0].Qclass == dns.ClassINET && strings.EqualFold(r.Question[0].Name, q.Question[0].Name)
}
func (s session) query(ctx context.Context, q *dns.Msg, wire string, probe bool) (*dns.Msg, error) {
	var negative *dns.Msg
	chain := s.chain()
	if probe && len(chain) > 1 {
		chain = chain[:1]
	}
	for i, r := range chain {
		if ctx.Err() != nil {
			break
		}
		route := Route{Device: r.Interface}
		start := time.Now()
		if r.Egress != "" {
			var err error
			if s.path == nil {
				err = errors.New("no DNS routing provider")
			} else {
				route, err = s.path(r.Egress)
			}
			if err != nil || route.Device == "" || route.Mark == 0 || !route.Source.Is4() {
				s.record(r.Name, "", start, errors.New("requested DNS egress unavailable"))
				continue
			}
		}
		addrs := s.addresses(ctx, r)
		if len(addrs) == 0 {
			s.record(r.Name, "", start, errors.New("no usable DNS server discovered"))
			continue
		}
		for _, addr := range addrs {
			if ctx.Err() != nil {
				break
			}
			ep := endpoint{addr, route, r.Name}
			key := fmt.Sprintf("%s|%s|%s|%s|%s|%d|", s.selected, r.Name, addr, route.Device, route.Source, route.Mark) + wire
			if !probe {
				if res := s.cached(key); res != nil {
					return res, nil
				}
			}
			start = time.Now()
			res, err := s.client(ep, r).exchange(ctx, q)
			if err != nil || !validResponse(res, q) {
				s.record(r.Name, addr.String(), start, errors.New("DNS transport or response validation failed"))
				continue
			}
			if res.Rcode == dns.RcodeServerFailure || res.Rcode == dns.RcodeRefused {
				s.record(r.Name, addr.String(), start, fmt.Errorf("upstream returned %s", dns.RcodeToString[res.Rcode]))
				negative = res
				if i+1 < len(chain) || len(addrs) > 1 {
					continue
				}
			} else {
				s.record(r.Name, addr.String(), start, nil)
			}
			if probe {
				return res, nil
			}
			return s.remember(res, key)
		}
	}
	if negative != nil && !probe {
		return s.remember(negative, "")
	}
	return nil, errors.New("no usable DNS answer")
}

// Probe only admin-selected names. No fallback, VIP lease or cache effects.
func (h *Handler) Monitor(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		h.generation.RLock()
		cfg := h.plan
		h.generation.RUnlock()
		for _, r := range cfg.DNS.Resolvers {
			if r.Probe == "" || ctx.Err() != nil {
				continue
			}
			h.generation.RLock()
			if cfg == h.plan {
				query := new(dns.Msg).SetQuestion(dns.Fqdn(r.Probe), dns.TypeA)
				sub, cancel := context.WithTimeout(ctx, 3*time.Second)
				_, _ = (session{h, r.Name}).query(sub, query, "", true)
				cancel()
			}
			h.generation.RUnlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
