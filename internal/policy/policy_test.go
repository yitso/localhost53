package policy

import (
	"net/netip"
	"testing"

	"github.com/yitso/localhost53/internal/config"
)

func TestOrdered(t *testing.T) {
	c, err := config.Load("../../configs/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	src := netip.MustParseAddr("192.168.50.100")
	dst := netip.MustParseAddr("10.20.0.9")
	for _, tc := range []struct {
		domain string
		want   bool
	}{{"OPENAI.COM.", true}, {"a.openai.com", true}, {"notopenai.com", false}, {"openai.com.invalid", false}} {
		if MatchName(c.Rules[0].Match, []string{tc.domain}) != tc.want {
			t.Error(tc)
		}
	}
	if Select(c, src, dst, nil, 17, 123) != "secondary" {
		t.Fatal("CIDR must precede UDP rule")
	}
	c.Rules[2].Egress = "secondary"
	if Select(c, src, netip.MustParseAddr("8.8.8.8"), nil, 17, 123) != "secondary" || Select(c, src, netip.MustParseAddr("8.8.8.8"), nil, 6, 123) != "home" {
		t.Fatal("transport match")
	}
	c.Geo = map[string][]netip.Prefix{"CN": {netip.MustParsePrefix("10.0.0.0/8")}}
	if !Matches(c, config.Match{GeoIP: []string{"CN"}}, src, dst, nil) {
		t.Fatal("geoip")
	}
}
