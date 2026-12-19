package resolver

import "testing"

func TestCounterRetention(t *testing.T) {
	var c counters
	c.add(3601, query)
	c.add(3604, cacheHit)
	c.add(3605, cacheMiss)
	if c.ring[0].At != 3600 || c.ring[0].Queries != 1 || c.ring[0].Hits != 1 || c.ring[1].Misses != 1 {
		t.Fatal("bucket boundaries")
	}
	c.add(7200, query)
	c.add(7200, failure)
	if c.ring[0].Hits != 0 || c.total.Hits != 1 || c.total.Queries != 2 || c.ring[0].Failures != 1 {
		t.Fatal("retention")
	}
}
