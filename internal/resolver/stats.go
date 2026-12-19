package resolver

import "time"

// The console only needs aggregates. Keep one hour at five-second resolution,
// with no client identifiers, questions or response payloads.
type Sample struct {
	At                              int64
	Queries, Failures, Hits, Misses uint64
}
type Stats struct {
	Total   Sample
	Samples []Sample
}
type counters struct {
	total Sample
	ring  [720]Sample
}

const (
	query = iota
	failure
	cacheHit
	cacheMiss
)

func (h *Handler) count(event int) {
	if !h.cfg.Web.Listen.IsValid() && !h.cfg.ResolverOnly && !h.cfg.Userspace && !h.cfg.SNI.Enabled() {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.stats.add(time.Now().Unix(), event)
}
func (c *counters) add(t int64, event int) {
	t -= t % 5
	slot := &c.ring[t/5%int64(len(c.ring))]
	if slot.At != t {
		*slot = Sample{At: t}
	}
	for _, p := range []*Sample{slot, &c.total} {
		switch event {
		case query:
			p.Queries++
		case failure:
			p.Failures++
		case cacheHit:
			p.Hits++
		case cacheMiss:
			p.Misses++
		}
	}
}

func (h *Handler) Stats() Stats {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := time.Now().Unix()
	s := Stats{Total: h.stats.total}
	for _, p := range h.stats.ring {
		if p.At > now-3600 && p.At <= now {
			s.Samples = append(s.Samples, p)
		}
	}
	return s
}
