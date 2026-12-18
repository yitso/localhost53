package web

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yitso/localhost53/internal/config"
)

func TestToken(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := Listen(netip.MustParseAddrPort("0.0.0.0:8053"), dir); err == nil {
		t.Fatal("public listener")
	}
	var old string
	for range 2 {
		ln, token, err := Listen(netip.MustParseAddrPort("127.0.0.1:0"), dir)
		if err != nil {
			t.Fatal(err)
		}
		ln.Close()
		path := filepath.Join(dir, "web.token")
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if len(token) < 32 || token == old || strings.TrimSpace(string(b)) != token || info.Mode().Perm() != 0600 {
			t.Fatal("token lifecycle")
		}
		old = token
	}
}

func TestConsole(t *testing.T) {
	cfg, err := config.Load("../../configs/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	c := Console{Snapshot: func() Snapshot { return Snapshot{Server: cfg.Server} }, Config: func() *config.Config { return cfg }}
	handler := c.Server("test").Handler
	check := func(method, path, token, origin, body string, code int) string {
		t.Helper()
		req := httptest.NewRequest(method, "http://127.0.0.1:8053"+path, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if origin == "foreign-host" {
			req.Host = "other.test:8053"
		} else {
			req.Header.Set("Origin", origin)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != code || rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Content-Security-Policy") == "" {
			t.Fatalf("%s %s: got %d want %d", method, path, rec.Code, code)
		}
		return rec.Body.String()
	}
	for _, path := range []string{"/", "/app.js", "/app.css", "/logo.svg"} {
		if check("GET", path, "", "", "", 200) == "" {
			t.Fatal("missing asset", path)
		}
	}
	check("GET", "/api/status", "", "", "", 401)
	check("GET", "/api/status?token=test", "wrong", "", "", 401)
	check("GET", "/api/status", "test", "foreign-host", "", 403)
	check("GET", "/api/status", "test", "https://other.test", "", 403)
	if !strings.Contains(check("GET", "/api/status", "test", "", "", 200), "192.168.50.2/24") {
		t.Fatal("status")
	}
	q := `{"Client":"192.168.50.100","Domain":"www.openai.com","Destination":"198.51.100.3","Protocol":6,"Port":443}`
	if result := check("POST", "/api/trace", "test", "http://127.0.0.1:8053", q, 200); !strings.Contains(result, `"Egress":"secondary","Rule":1`) {
		t.Fatal(result)
	}
	check("POST", "/api/trace", "test", "", strings.ReplaceAll(q, "192.168.50.100", "10.1.1.1"), 400)
	check("POST", "/api/trace", "test", "", q+q, 400)
	check("POST", "/api/reload", "test", "", "", 404)
	n := 0
	c.Reload = func() error {
		n++
		if n == 1 {
			return errors.New("rejected")
		}
		return nil
	}
	handler = c.Server("test").Handler
	check("POST", "/api/reload", "", "", "", 401)
	check("GET", "/api/reload", "test", "", "", http.StatusMethodNotAllowed)
	check("POST", "/api/reload", "test", "", "", 422)
	check("POST", "/api/reload", "test", "", "", 204)
	if n != 2 {
		t.Fatal("unauthorized reload")
	}
}
