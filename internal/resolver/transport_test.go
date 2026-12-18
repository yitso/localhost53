package resolver

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/yitso/localhost53/internal/config"
	"github.com/yitso/localhost53/internal/fakeip"
)

func answer(q *dns.Msg, last byte) *dns.Msg {
	r := new(dns.Msg).SetReply(q)
	r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120}, A: net.IPv4(198, 51, 100, last)}}
	return r
}
func TestSecureTransports(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.Header.Get("Content-Type") != wireType || r.TLS.ServerName != "example.com" {
			t.Error("invalid request")
		}
		q := new(dns.Msg)
		b, _ := io.ReadAll(r.Body)
		if q.Unpack(b) != nil || q.Id != 0 {
			t.Error("invalid DoH query")
			return
		}
		msg := answer(q, 11)
		msg.Ns = answer(q, 10).Answer
		msg.Ns[0].Header().Ttl = 2
		msg.SetEdns0(1232, true)
		resp, _ := msg.Pack()
		w.Header().Set("Age", "25")
		w.Header().Set("Content-Type", wireType)
		w.Write(resp)
	}))
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	ap := netip.MustParseAddrPort(srv.Listener.Addr().String())
	u := strings.Replace(srv.URL, "127.0.0.1", "example.com", 1) + "/dns-query"
	q := new(dns.Msg).SetQuestion("example.test.", dns.TypeA)
	q.Id = 4321
	check := func(addr netip.AddrPort, r config.Resolver, last byte) {
		tr := newTransport(endpoint{address: addr}, r, roots)
		defer tr.close()
		a, err := tr.exchange(context.Background(), q)
		if err != nil || !validResponse(a, q) || ip(a.Answer[0].(*dns.A)).As4()[3] != last {
			t.Fatalf("%s: %v, %v", r.Type, a, err)
		}
		if r.Type == "doh" && (a.Answer[0].Header().Ttl != 95 || a.Ns[0].Header().Ttl != 0 || !a.IsEdns0().Do()) {
			t.Fatalf("wrong TTL or OPT after DoH Age adjustment: %v", a)
		}
	}
	check(ap, config.Resolver{Type: "doh", URL: u}, 11)
	bad := newTransport(endpoint{address: ap}, config.Resolver{Type: "doh", URL: strings.Replace(u, "example.com", "wrong.test", 1)}, roots)
	if _, err := bad.exchange(context.Background(), q); err == nil {
		t.Fatal("accepted wrong certificate name")
	}
	bad.close()
	cfg := &tls.Config{Certificates: srv.TLS.Certificates, NextProtos: []string{"doq"}}
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	ds := &dns.Server{Listener: ln, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { w.WriteMsg(answer(q, 12)) })}
	go ds.ActivateAndServe()
	defer ds.Shutdown()
	check(netip.MustParseAddrPort(ln.Addr().String()), config.Resolver{Type: "dot", ServerName: "example.com"}, 12)
	listener, err := quic.ListenAddr("127.0.0.1:0", cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	done := make(chan bool, 1)
	go func() {
		conn, e := listener.Accept(ctx)
		if e != nil {
			return
		}
		stream, e := conn.AcceptStream(ctx)
		if e != nil {
			return
		}
		b, e := io.ReadAll(stream)
		if e != nil || len(b) < 2 || len(b) != int(binary.BigEndian.Uint16(b))+2 {
			return
		}
		req := new(dns.Msg)
		if req.Unpack(b[2:]) != nil || req.Id != 0 {
			return
		}
		resp, _ := answer(req, 13).Pack()
		stream.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(resp))), resp...))
		stream.Close()
		done <- true
	}()
	check(netip.MustParseAddrPort(listener.Addr().String()), config.Resolver{Type: "doq", ServerName: "example.com"}, 13)
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("QUIC timeout")
	}
}
func TestSplitDNS(t *testing.T) {
	c, err := config.Load("../../configs/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c.Server.Clients = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	c.DNS.Upstream = nil
	for i, name := range []string{"one", "two"} {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		ds := &dns.Server{Listener: ln, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) { w.WriteMsg(answer(q, byte(i+1))) })}
		go ds.ActivateAndServe()
		defer ds.Shutdown()
		c.DNS.Resolvers = append(c.DNS.Resolvers, config.Resolver{Name: name, Address: netip.MustParseAddrPort(ln.Addr().String()), Type: "tcp"})
	}
	c.DNS.DefaultResolver = "one"
	c.DNS.DNSRules = []config.DNSRule{{Match: config.DNSMatch{Source: []netip.Prefix{netip.MustParsePrefix("127.0.0.2/32")}, Suffix: []string{"split.test"}}, Resolver: "two"}}
	h := New(fakeip.New(c, fakeip.State{}, backend{}))
	defer h.Close()
	ask := func(client, name string, last byte) {
		t.Helper()
		q := new(dns.Msg).SetQuestion(name, dns.TypeA)
		r, err := h.resolve(context.Background(), q, netip.MustParseAddr(client))
		if last == 0 {
			if err == nil {
				t.Error("strict resolver leaked")
			}
			return
		}
		if err != nil || ip(r.Answer[0].(*dns.A)).As4()[3] != last {
			t.Fatal(name, err, r)
		}
	}
	for range 2 {
		ask("127.0.0.1", "a.split.test.", 1)
		ask("127.0.0.2", "a.split.test.", 2)
		ask("127.0.0.2", "notsplit.test.", 1)
	}
	if h.Health()["two"].Success != 1 {
		t.Fatal("cache scope")
	}
	next := *c
	next.DNS.Resolvers = append([]config.Resolver{}, c.DNS.Resolvers...)
	next.DNS.Resolvers[1].Egress = "secondary"
	if err := h.Reload(&next); err != nil {
		t.Fatal(err)
	}
	ask("127.0.0.2", "a.split.test.", 0)
	backup := next
	backup.DNS.Resolvers = append([]config.Resolver{}, next.DNS.Resolvers...)
	backup.DNS.Resolvers[1].Fallback = "one"
	if err := h.Reload(&backup); err != nil {
		t.Fatal(err)
	}
	ask("127.0.0.2", "a.split.test.", 1)
	wire, _ := new(dns.Msg).SetQuestion("lan.test.", dns.TypeA).Pack()
	for _, method := range []string{"GET", "POST"} {
		req := httptest.NewRequest(method, "https://gw.test/dns-query?dns="+base64.RawURLEncoding.EncodeToString(wire), bytes.NewReader(wire))
		req.RemoteAddr = "127.0.0.1:4563"
		req.Header.Set("Content-Type", wireType)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 200 || new(dns.Msg).Unpack(rec.Body.Bytes()) != nil {
			t.Fatal("DoH", method, rec.Code)
		}
	}
}
func TestDiscovery(t *testing.T) {
	got := resolvConf([]byte("nameserver 127.0.0.53\nnameserver 192.168.1.1\nnameserver ::1\n"))
	if len(got) != 1 || got[0].String() != "192.168.1.1:53" {
		t.Fatal(got)
	}
	got, found := linkAddresses([]linkServer{{Index: 3, Family: 2, Bytes: []byte{10, 1, 0, 1}}, {Index: 4, Family: 2, Bytes: []byte{10, 2, 0, 1}, Port: 5353}}, 4)
	if !found || len(got) != 1 || got[0].String() != "10.2.0.1:5353" {
		t.Fatal(got)
	}
}
