package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/yitso/localhost53/internal/config"
)

func TestEdit(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	raw, err := os.ReadFile("../../configs/split-dns.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	current, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	reject := true
	edit := &Editor{Path: path, Dir: dir, Serialize: func(f func() error) error { return f() }, Apply: func(next *config.Config) error {
		if reject {
			return errors.New("kernel rejected policy")
		}
		current = next
		return nil
	}}
	ui := Console{Config: func() *config.Config { return current }, Editor: edit}
	server := ui.Server("secret").Handler
	post := func(d document, action string, want int) preview {
		t.Helper()
		b, _ := json.Marshal(d)
		r := httptest.NewRequest("POST", "http://localhost:8053/api/config/"+action, bytes.NewReader(b))
		r.Header.Set("Authorization", "Bearer secret")
		w := httptest.NewRecorder()
		server.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("want %d, got %d %s", want, w.Code, w.Body)
		}
		var p preview
		if want == 200 && json.Unmarshal(w.Body.Bytes(), &p) != nil {
			t.Fatal("missing preview")
		}
		return p
	}
	doc, _, err := edit.read()
	if err != nil {
		t.Fatal(err)
	}
	dns := doc.Config["dns"].(map[string]any)
	dns["default_resolver"] = "invalid"
	post(doc, "validate", 422)
	dns["default_resolver"] = "private"
	if post(doc, "validate", 200).Restart {
		t.Fatal("policy should be live")
	}
	post(doc, "save", 422)
	if b, _ := os.ReadFile(path); !bytes.Equal(raw, b) {
		t.Fatal("no rollback")
	}
	reject = false
	post(doc, "save", 200)
	if current.DNS.DefaultResolver != "private" {
		t.Fatal("policy not applied")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "web.previous.yaml")); !bytes.Equal(raw, b) {
		t.Fatal("bad backup")
	}
	post(doc, "save", 409)
	doc, _, _ = edit.read()
	doc.Config["dns"].(map[string]any)["cache_size"] = 500
	if !post(doc, "validate", 200).Restart {
		t.Fatal("unsafe change was live")
	}
	post(doc, "save", 422)
	doc.Config["geo_file"] = "/a/path"
	post(doc, "validate", 422)
}
