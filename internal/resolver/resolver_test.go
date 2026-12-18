package resolver

import (
	"context"
	"github.com/miekg/dns"
	"github.com/yitso/localhost53/internal/config"
	"github.com/yitso/localhost53/internal/fakeip"
	"net"
	"net/netip"
	"testing"
	"time"
)

type backend struct{}

func (backend) Publish(*config.Config, fakeip.State) error { return nil }
func (backend) Active(netip.Addr) (bool, error)            { return false, nil }
func (backend) Available(string) bool                      { return true }
func TestResolver(t *testing.T) {
	c, err := config.Load("../../configs/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udp, err := net.ListenPacket("udp4", tcp.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.DNS.Upstream = []netip.AddrPort{netip.MustParseAddrPort(tcp.Addr().String())}
	h := New(fakeip.New(c, fakeip.State{}, backend{}))
	for _, srv := range []*dns.Server{{Listener: tcp}, {PacketConn: udp}} {
		srv.Handler = dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			r := new(dns.Msg).SetReply(q)
			r.AuthenticatedData = true
			if w.RemoteAddr().Network() == "udp" {
				r.Truncated = true
			} else {
				for _, rr := range []string{q.Question[0].Name + " 100 IN CNAME target.test.", "target.test. 100 IN A 198.51.100.10", "target.test. 100 IN A 198.51.100.11"} {
					a, _ := dns.NewRR(rr)
					r.Answer = append(r.Answer, a)
				}
			}
			_ = w.WriteMsg(r)
		})
		go srv.ActivateAndServe()
		defer srv.Shutdown()
	}
	src := netip.MustParseAddr("192.168.50.100")
	query := func(name string, typ uint16) *dns.Msg {
		q := new(dns.Msg).SetQuestion(name, typ)
		q.SetEdns0(1232, true)
		r, err := h.resolve(context.Background(), q, src)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for i := 0; i < 2; i++ {
		r := query("openai.com.", dns.TypeA)
		if r.AuthenticatedData || len(r.Answer) != 3 || ip(r.Answer[1].(*dns.A)) != c.DNS.VIP.Start || ip(r.Answer[2].(*dns.A)) != c.DNS.VIP.Start.Next() || r.Answer[1].Header().Ttl != 60 {
			t.Fatal(r)
		}
	}
	for _, typ := range []uint16{dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB, dns.TypeANY} {
		if r := query("openai.com.", typ); len(r.Answer) != 0 || r.AuthenticatedData {
			t.Fatal(r)
		}
	}
	if r := query("notopenai.com.", dns.TypeA); !r.AuthenticatedData || ip(r.Answer[1].(*dns.A)).String() != "198.51.100.10" {
		t.Fatal(r)
	}
	now := time.Now()
	for _, e := range h.cache {
		if age(e, now.Add(time.Hour)) != nil {
			t.Fatal("expired cache hit")
		}
	}
}
