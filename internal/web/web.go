// Package web serves the optional loopback console and policy editor.
package web

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/yitso/localhost53/internal/config"
	"github.com/yitso/localhost53/internal/fakeip"
	"github.com/yitso/localhost53/internal/netstack"
	"github.com/yitso/localhost53/internal/policy"
	"github.com/yitso/localhost53/internal/resolver"
	"golang.org/x/net/netutil"
)

//go:embed assets/*
var assets embed.FS

type Exit struct {
	config.Egress
	Index                 int
	ActiveSource, NextHop netip.Addr
	Effective, Error      string
}
type Snapshot struct {
	AddressMode  string
	SNI          config.SNI
	ResolverOnly bool
	Userspace    *netstack.Stats
	Now, Started time.Time
	Server       config.Server
	DNS          config.DNS
	Gateway      config.Gateway
	Exits        []Exit
	Bindings     fakeip.State
	Stats        resolver.Stats
	Rules        []config.Rule
	LastError    string
	AllowReload  bool
	AllowEdit    bool
	Resolvers    map[string]resolver.Health
}

type Console struct {
	Snapshot  func() Snapshot
	Config    func() *config.Config
	Reload    func() error
	Editor    *Editor
	reloading sync.Mutex
}

// Listen reserves the port before any kernel changes. Each start replaces
// the token atomically inside the daemon's private, locked directory.
func Listen(addr netip.AddrPort, dir string) (net.Listener, string, error) {
	if addr.Addr() != netip.MustParseAddr("127.0.0.1") {
		return nil, "", errors.New("web console requires 127.0.0.1")
	}
	ln, err := net.Listen("tcp4", addr.String())
	if err != nil {
		return nil, "", err
	}
	token := rand.Text() + rand.Text()
	tmp, err := os.CreateTemp(dir, ".web-token-")
	if err == nil {
		defer os.Remove(tmp.Name())
		_, err = io.WriteString(tmp, token+"\n")
		if closeErr := tmp.Close(); err == nil {
			err = closeErr
		}
		if err == nil {
			err = os.Rename(tmp.Name(), filepath.Join(dir, "web.token"))
		}
	}
	if err != nil {
		ln.Close()
		return nil, "", err
	}
	return netutil.LimitListener(ln, 16), token, nil
}

func (c *Console) Server(token string) *http.Server {
	mux := http.NewServeMux()
	for path, file := range map[string]string{"/{$}": "index.html", "/app.css": "app.css", "/app.js": "app.js", "/editor.js": "editor.js", "/editor.css": "editor.css", "/logo.svg": "logo.svg"} {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			http.ServeFileFS(w, r, assets, "assets/"+file)
		})
	}
	mux.HandleFunc("GET /api/status", func(w http.ResponseWriter, r *http.Request) {
		respond(w, c.Snapshot())
	})
	mux.HandleFunc("POST /api/trace", c.trace)
	if c.Editor != nil {
		c.editorRoutes(mux)
	}
	if c.Reload != nil {
		mux.HandleFunc("POST /api/reload", func(w http.ResponseWriter, r *http.Request) {
			if !c.reloading.TryLock() {
				http.Error(w, "reload in progress", 409)
				return
			}
			defer c.reloading.Unlock()
			if err := c.Reload(); err != nil {
				http.Error(w, err.Error(), 422)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; object-src 'none'; form-action 'none'")
		host, _, err := net.SplitHostPort(r.Host)
		origin := r.Header.Get("Origin")
		if err != nil || (host != "127.0.0.1" && host != "localhost") || (origin != "" && origin != "http://"+r.Host) || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			http.Error(w, "forbidden", 403)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			if token == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
				http.Error(w, "unauthorized", 401)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
	return &http.Server{Handler: handler, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192}
}

func respond(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// Evaluate the configured rule list only. Never send DNS or other packets.
func (c *Console) trace(w http.ResponseWriter, r *http.Request) {
	var q struct {
		Client, Destination netip.Addr
		Domain              string
		Protocol            uint8
		Port                uint16
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	d.DisallowUnknownFields()
	cfg := c.Config()
	if d.Decode(&q) != nil || d.Decode(new(any)) != io.EOF || !cfg.Server.Allowed(q.Client) || len(q.Domain) > 254 {
		http.Error(w, "invalid client or domain", 400)
		return
	}
	if cfg.ResolverOnly {
		if q.Domain == "" {
			http.Error(w, "domain required", 400)
			return
		}
		name, n := policy.DNS(cfg, q.Client, q.Domain)
		if name == "" {
			name = cfg.DNS.Upstream[0].String()
		}
		respond(w, struct {
			Resolver string
			DNSRule  int
		}{name, n})
		return
	}
	if cfg.SNI.Enabled() {
		if q.Domain == "" {
			http.Error(w, "domain required", 400)
			return
		}
		q.Destination = netip.Addr{}
		q.Protocol, q.Port = 6, 443
	} else if !config.ValidIP(q.Destination) || cfg.Server.Address.Contains(q.Destination) || q.Protocol == 0 || ((q.Protocol == 6 || q.Protocol == 17) != (q.Port != 0)) {
		http.Error(w, "invalid client, destination or transport", 400)
		return
	}
	var names []string
	if q.Domain != "" {
		names = []string{q.Domain}
	}
	name, number := policy.Trace(cfg, q.Client, q.Destination, names, q.Protocol, q.Port)
	resolver, dnsNumber := policy.DNS(cfg, q.Client, q.Domain)
	respond(w, struct {
		Egress   string
		Rule     int
		Resolver string
		DNSRule  int
	}{name, number, resolver, dnsNumber})
}
