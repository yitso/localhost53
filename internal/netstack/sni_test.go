package netstack

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/yitso/localhost53/internal/config"
	"github.com/yitso/localhost53/internal/resolver"
)

type dnsReply struct {
	dns.ResponseWriter
	msg *dns.Msg
}

func (d *dnsReply) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 56000}
}
func (d *dnsReply) WriteMsg(r *dns.Msg) error { d.msg = r; return nil }

func TestSingleIP(t *testing.T) {
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream := &dns.Server{PacketConn: udp, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		r := new(dns.Msg).SetReply(q)
		name := q.Question[0].Name
		ip := "203.0.113.8"
		switch name {
		case "local.example.com.":
			ip = "192.168.50.240"
		case "fake.example.com.", "proxy.test.":
			ip = "198.18.0.21"
		}
		rr, _ := dns.NewRR(name + " 120 IN A " + ip)
		r.Answer = []dns.RR{rr}
		_ = w.WriteMsg(r)
	})}
	go upstream.ActivateAndServe()
	defer upstream.Shutdown()
	c, err := config.ParseResolver([]byte(fmt.Sprintf(`mode: sni
server: {lan_interface: lo0, address: 127.0.0.1/32, allowed_clients: [127.0.0.1/32]}
dns: {upstream: ["%s"]}
sni: {https_port: 443, http_port: 80}
egress: [{name: direct, interface: system}]
rules: [{match: {domain_suffix: [example.com]}, egress: direct}]
`, udp.LocalAddr())))
	if err != nil {
		t.Fatal(err)
	}
	h := resolver.NewResolver(c)
	defer h.Close()
	ask := func(name string, typ uint16) *dns.Msg {
		w := new(dnsReply)
		h.ServeDNS(w, new(dns.Msg).SetQuestion(name, typ))
		return w.msg
	}
	endpoint := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, r.Host) })
	secure := httptest.NewTLSServer(endpoint)
	defer secure.Close()
	plain := httptest.NewServer(endpoint)
	defer plain.Close()
	p := Proxy{DNS: h, dial: func(ctx context.Context, network string, target netip.AddrPort, dev string) (net.Conn, error) {
		if dev != "system" || target.Addr().String() != "203.0.113.8" {
			t.Errorf("bad target %v via %s", target, dev)
		}
		dest := secure.Listener
		if target.Port() == 80 {
			dest = plain.Listener
		} else if target.Port() != 443 {
			t.Error(target)
		}
		return (&net.Dialer{}).DialContext(ctx, network, dest.Addr().String())
	}}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer ln.Close()
	go p.Serve(ctx, ln, true)
	roots := x509.NewCertPool()
	roots.AddCert(secure.Certificate())
	https := func(name string, want bool) {
		t.Helper()
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp4", ln.Addr().String(), &tls.Config{RootCAs: roots, ServerName: name})
		if err != nil {
			if want {
				t.Fatal(err)
			}
			return
		}
		defer conn.Close()
		if !want {
			t.Fatal("unexpected TLS grant", name)
		}
		if !conn.ConnectionState().PeerCertificates[0].Equal(secure.Certificate()) {
			t.Fatal("wrong TLS peer")
		}
	}
	https("example.com", false)
	for _, name := range []string{"local.example.com.", "fake.example.com.", "proxy.test."} {
		if m := ask(name, dns.TypeA); m.Rcode != dns.RcodeServerFailure {
			t.Fatal(m)
		}
	}
	if m := ask("notexample.com.", dns.TypeA); len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "203.0.113.8" {
		t.Fatal(m)
	}
	for _, typ := range []uint16{dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB} {
		if m := ask("example.com.", typ); m.Rcode != 0 || len(m.Answer) != 0 {
			t.Fatal(m)
		}
	}
	if m := ask("example.com.", dns.TypeA); len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "127.0.0.1" || m.Answer[0].Header().Ttl > 60 || m.AuthenticatedData {
		t.Fatal(m)
	}
	if _, ok := h.Grant(netip.MustParseAddr("127.0.0.2"), "example.com"); ok {
		t.Fatal("grant crossed clients")
	}
	https("example.com", true)
	https("other.example.com", false)
	https("127.0.0.1", false)
	for _, v := range []struct {
		method, host string
		status       int
	}{{"GET", "example.com", 200}, {"GET", "evil.example.com", 403}, {"CONNECT", "example.com", 403}} {
		r := httptest.NewRequest(v.method, "/", nil)
		r.Host = v.host
		r.RemoteAddr = "127.0.0.1:1234"
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		body, _ := io.ReadAll(w.Result().Body)
		if w.Code != v.status || w.Code == 200 && string(body) != v.host {
			t.Fatalf("%v: %d %q", v, w.Code, body)
		}
	}
	if err := h.Reload(c); err != nil {
		t.Fatal(err)
	}
	https("example.com", false)
}
