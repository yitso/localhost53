package dataplane

import (
	"testing"

	nl "github.com/vishvananda/netlink"
	"github.com/yitso/localhost53/internal/config"
	"golang.org/x/sys/unix"
)

func TestOwnership(t *testing.T) {
	s := config.Server{Shift: 16, Priority: 1000}
	e := config.Egress{ID: 3, Table: 10001}
	w := routingRule(s, e)
	r := *w
	if !sameRule(r, w) {
		t.Fatal("owned rule not recognized")
	}
	r.Protocol = 0
	if sameRule(r, w) {
		t.Fatal("foreign rule")
	}
	route := nl.Route{Protocol: protocol, Priority: 8000, Type: unix.RTN_UNICAST}
	if !ownedRoute(route, 8000) || ownedRoute(route, 8001) {
		t.Fatal("wrong route ownership")
	}
}

func TestExplicitFallback(t *testing.T) {
	c := &config.Config{Egress: []config.Egress{{Name: "a"}, {Name: "b"}}}
	h := map[string]Health{"a": {Error: "down"}, "b": {}}
	if _, ok := targets(c, h)["a"]; ok {
		t.Fatal("implicit fallback")
	}
	c.Egress[0].Fallback = "b"
	if targets(c, h)["a"].Name != "b" {
		t.Fatal("explicit fallback")
	}
}
