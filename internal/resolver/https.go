package resolver

import (
	"encoding/base64"
	"io"
	"mime"
	"net"
	"net/http"

	"github.com/miekg/dns"
)

type httpReply struct {
	dns.ResponseWriter
	remote *net.TCPAddr
	msg    *dns.Msg
}

func (r *httpReply) RemoteAddr() net.Addr      { return r.remote }
func (r *httpReply) WriteMsg(m *dns.Msg) error { r.msg = m; return nil }

// ServeHTTP is mounted only on the LAN-bound, TLS-enabled DNS listener.
// Never trust proxy headers when determining the policy client.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Path != "/dns-query" {
		http.NotFound(w, r)
		return
	}
	address, err := net.ResolveTCPAddr("tcp4", r.RemoteAddr)
	if err != nil || !h.cfg.Server.Allowed(address.AddrPort().Addr().Unmap()) {
		http.Error(w, "forbidden", 403)
		return
	}
	var b []byte
	switch r.Method {
	case http.MethodGet:
		b, err = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
	case http.MethodPost:
		if m, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); m != wireType {
			http.Error(w, "expected DNS wire format", 415)
			return
		}
		b, err = io.ReadAll(http.MaxBytesReader(w, r.Body, 65535))
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", 405)
		return
	}
	q := new(dns.Msg)
	if err != nil || len(b) > 65535 || q.Unpack(b) != nil {
		http.Error(w, "invalid DNS message", 400)
		return
	}
	reply := &httpReply{remote: address}
	h.ServeDNS(reply, q)
	if reply.msg == nil {
		http.Error(w, "empty response", 500)
		return
	}
	body, err := reply.msg.Pack()
	if err != nil {
		http.Error(w, "invalid response", 500)
		return
	}
	w.Header().Set("Content-Type", wireType)
	_, _ = w.Write(body)
}
