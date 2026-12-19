package resolver

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/yitso/localhost53/internal/config"
)

// Route is the kernel path of the DNS socket, independent of the eventual
// traffic policy. A zero value uses the host routing policy.
type Route struct {
	Device string
	Source netip.Addr
	Mark   uint32
}

func (r Route) dialer(udp bool) *net.Dialer {
	d := &net.Dialer{Control: r.control}
	if r.Source.IsValid() {
		if udp {
			d.LocalAddr = &net.UDPAddr{IP: r.Source.AsSlice()}
		} else {
			d.LocalAddr = &net.TCPAddr{IP: r.Source.AsSlice()}
		}
	}
	return d
}

type endpoint struct {
	address netip.AddrPort
	route   Route
	name    string
}
type transport struct {
	ep   endpoint
	cfg  config.Resolver
	tls  *tls.Config
	http *http.Transport
	mu   sync.Mutex
	dot  *dns.Conn
	last time.Time
}

func newTransport(ep endpoint, r config.Resolver, roots *x509.CertPool) *transport {
	t := &transport{ep: ep, cfg: r, tls: &tls.Config{RootCAs: roots, ServerName: r.ServerName, MinVersion: tls.VersionTLS12}}
	if r.Type == "doh" {
		u, _ := url.Parse(r.URL)
		t.tls.ServerName = u.Hostname()
		t.http = &http.Transport{TLSClientConfig: t.tls, ForceAttemptHTTP2: true, MaxConnsPerHost: 8, MaxIdleConnsPerHost: 4, IdleConnTimeout: 45 * time.Second, DisableCompression: true, MaxResponseHeaderBytes: 16384,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				// Dial the numeric bootstrap IP only. TLS and HTTP retain the URI host.
				return ep.route.dialer(false).DialContext(ctx, "tcp4", ep.address.String())
			}}
	}
	return t
}
func (t *transport) close() {
	if t.http != nil {
		t.http.CloseIdleConnections()
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.dot != nil {
		t.dot.Close()
		t.dot = nil
	}
}
func (t *transport) exchange(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, 1600*time.Millisecond)
	defer cancel()
	switch t.cfg.Type {
	case "doh", "doq":
		msg := q.Copy()
		msg.Id = 0
		wire, err := msg.Pack()
		if err != nil {
			return nil, err
		}
		var b []byte
		var age uint32
		if t.cfg.Type == "doh" {
			b, age, err = t.https(ctx, wire)
		} else {
			b, err = t.quic(ctx, wire)
		}
		if err != nil {
			return nil, err
		}
		res := new(dns.Msg)
		if err = res.Unpack(b); err != nil || res.Id != 0 {
			return nil, errors.New("invalid encrypted DNS response")
		}
		if age > 0 {
			reduceTTL(res, age)
		}
		res.Id = q.Id
		return res, nil
	case "dot":
		return t.dotQuery(ctx, q)
	}
	network := "udp4"
	if t.cfg.Type == "tcp" {
		network = "tcp4"
	}
	cl := dns.Client{Net: network, Dialer: t.ep.route.dialer(network == "udp4"), UDPSize: 4096}
	r, _, err := cl.ExchangeContext(ctx, q, t.ep.address.String())
	if err == nil && r.Truncated && network == "udp4" {
		cl.Net = "tcp4"
		cl.Dialer = t.ep.route.dialer(false)
		r, _, err = cl.ExchangeContext(ctx, q, t.ep.address.String())
	}
	return r, err
}

func (t *transport) dotQuery(ctx context.Context, q *dns.Msg) (*dns.Msg, error) {
	// Only one outstanding question per stream. Retry an idle connection
	// closed by the server once, always over TLS to the same endpoint.
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.dot != nil && time.Since(t.last) > 45*time.Second {
		t.dot.Close()
		t.dot = nil
	}
	cl := dns.Client{Net: "tcp4-tls", Dialer: t.ep.route.dialer(false), TLSConfig: t.tls}
	for {
		reused := t.dot != nil
		if !reused {
			conn, err := cl.DialContext(ctx, t.ep.address.String())
			if err != nil {
				return nil, err
			}
			t.dot = conn
		}
		r, _, err := cl.ExchangeWithConnContext(ctx, q, t.dot)
		if err == nil {
			t.last = time.Now()
			return r, nil
		}
		t.dot.Close()
		t.dot = nil
		if !reused || ctx.Err() != nil {
			return nil, err
		}
	}
}

const wireType = "application/dns-message"

func (t *transport) https(ctx context.Context, b []byte) ([]byte, uint32, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.cfg.URL, bytes.NewReader(b))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", wireType)
	req.Header.Set("Accept", wireType)
	resp, err := t.http.RoundTrip(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || media != wireType || resp.StatusCode != http.StatusOK {
		return nil, 0, errors.New("invalid DoH response")
	}
	var age uint64
	if value := resp.Header.Get("Age"); value != "" {
		age, err = strconv.ParseUint(value, 10, 32)
		if err != nil {
			return nil, 0, errors.New("invalid DoH Age header")
		}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if len(body) > 65535 {
		return nil, 0, errors.New("oversized DoH response")
	}
	return body, uint32(age), err
}

func (t *transport) quic(ctx context.Context, b []byte) ([]byte, error) {
	lc := net.ListenConfig{Control: t.ep.route.control}
	addr := "0.0.0.0:0"
	if t.ep.route.Source.IsValid() {
		addr = t.ep.route.Source.String() + ":0"
	}
	packet, err := lc.ListenPacket(ctx, "udp4", addr)
	if err != nil {
		return nil, err
	}
	defer packet.Close()
	cfg := t.tls.Clone()
	cfg.NextProtos = []string{"doq"}
	conn, err := quic.Dial(ctx, packet, net.UDPAddrFromAddrPort(t.ep.address), cfg, &quic.Config{MaxIncomingStreams: -1, MaxIncomingUniStreams: -1})
	if err != nil {
		return nil, err
	}
	defer conn.CloseWithError(0, "")
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	stream.SetDeadline(deadline)
	if _, err = stream.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)); err != nil {
		return nil, err
	}
	if err = stream.Close(); err != nil {
		return nil, err
	}
	body, err := io.ReadAll(io.LimitReader(stream, 65538))
	if err != nil || len(body) < 2 || int(binary.BigEndian.Uint16(body)) != len(body)-2 {
		return nil, errors.New("invalid DoQ framing")
	}
	return body[2:], nil
}
