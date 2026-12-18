package web

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"syscall"

	"github.com/yitso/localhost53/internal/config"
	"github.com/yitso/localhost53/internal/fakeip"
	"go.yaml.in/yaml/v3"
)

// The operator chooses both paths on the command line. Requests cannot name
// files, change the console's permissions or change the GeoIP/TLS file paths.
type Editor struct {
	Path, Dir    string
	Parse        func([]byte) (*config.Config, error)
	Serialize    func(func() error) error
	Apply, Check func(*config.Config) error
}
type document struct {
	Revision string
	Config   map[string]any
}
type preview struct {
	Revision string
	YAML     string
	Restart  bool
}

var errConflict = errors.New("configuration changed on disk; reopen the editor")

func version(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func (e *Editor) parse(b []byte) (*config.Config, error) {
	if e.Parse != nil {
		return e.Parse(b)
	}
	return config.Parse(b)
}
func (e *Editor) read() (document, []byte, error) {
	var doc document
	fi, err := os.Lstat(e.Path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 1<<20 {
		return doc, nil, errors.New("editor requires a regular YAML file up to 1 MiB")
	}
	b, err := os.ReadFile(e.Path)
	if err != nil {
		return doc, nil, err
	}
	doc.Revision = version(b)
	if _, err = e.parse(b); err != nil {
		return doc, nil, err
	}
	err = yaml.Unmarshal(b, &doc.Config)
	return doc, b, err
}
func (c *Console) editorRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/config", func(w http.ResponseWriter, r *http.Request) {
		doc, _, err := c.Editor.read()
		if err != nil {
			http.Error(w, err.Error(), 422)
			return
		}
		respond(w, doc)
	})
	for _, action := range []string{"validate", "save"} {
		mux.HandleFunc("POST /api/config/"+action, func(w http.ResponseWriter, r *http.Request) {
			var doc document
			d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20))
			d.DisallowUnknownFields()
			if d.Decode(&doc) != nil || d.Decode(new(any)) != io.EOF || doc.Config == nil {
				http.Error(w, "invalid configuration document", 422)
				return
			}
			if !c.reloading.TryLock() {
				http.Error(w, "another edit or reload is in progress", 409)
				return
			}
			defer c.reloading.Unlock()
			var out preview
			err := c.Editor.Serialize(func() error {
				var err error
				out, err = c.Editor.update(c.Config(), doc, action == "save")
				return err
			})
			if err != nil {
				code := 422
				if errors.Is(err, errConflict) {
					code = 409
				}
				http.Error(w, err.Error(), code)
				return
			}
			respond(w, out)
		})
	}
}
func (e *Editor) update(current *config.Config, doc document, save bool) (preview, error) {
	var out preview
	prev, old, err := e.read()
	if err != nil {
		return out, err
	}
	if doc.Revision != prev.Revision {
		return out, errConflict
	}
	for _, key := range []string{"geo_file", "web"} {
		if !reflect.DeepEqual(prev.Config[key], doc.Config[key]) {
			return out, fmt.Errorf("%s is operator managed", key)
		}
	}
	for _, key := range []string{"certificate", "private_key"} {
		lookup := func(d document) any {
			dns, _ := d.Config["dns"].(map[string]any)
			enc, _ := dns["encrypted"].(map[string]any)
			return enc[key]
		}
		if !reflect.DeepEqual(lookup(doc), lookup(prev)) {
			return out, errors.New("TLS files are operator managed")
		}
	}
	var buf bytes.Buffer
	encoder := yaml.NewEncoder(&buf)
	encoder.SetIndent(2)
	if err = encoder.Encode(doc.Config); err != nil {
		return out, err
	}
	if err = encoder.Close(); err != nil {
		return out, err
	}
	next, err := e.parse(buf.Bytes())
	if err != nil {
		return out, err
	}
	if e.Check != nil {
		if err = e.Check(next); err != nil {
			return out, err
		}
	}
	reason := fakeip.Reloadable(current, next)
	out = preview{prev.Revision, buf.String(), reason != nil}
	if !save {
		return out, nil
	}
	if reason != nil {
		return out, reason
	}
	fi, err := os.Lstat(e.Path)
	if err != nil || !fi.Mode().IsRegular() {
		return out, errConflict
	}
	if err = replace(filepath.Join(e.Dir, "web.previous.yaml"), old, nil); err != nil {
		return out, err
	}
	if b, err := os.ReadFile(e.Path); err != nil || !bytes.Equal(old, b) {
		return out, errConflict
	}
	if err = replace(e.Path, buf.Bytes(), fi); err != nil {
		return out, err
	}
	if err = e.Apply(next); err != nil {
		if b, readErr := os.ReadFile(e.Path); readErr != nil || !bytes.Equal(buf.Bytes(), b) {
			return out, errors.Join(err, errConflict)
		}
		return out, errors.Join(err, replace(e.Path, old, fi))
	}
	out.Revision = version(buf.Bytes())
	return out, nil
}

// Stage and sync in the destination directory. Never truncate the live file.
func replace(path string, b []byte, original os.FileInfo) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".localhost53-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if original != nil {
		if stat, ok := original.Sys().(*syscall.Stat_t); ok {
			if err = f.Chown(int(stat.Uid), int(stat.Gid)); err != nil {
				return err
			}
		}
		if err = f.Chmod(original.Mode().Perm()); err != nil {
			return err
		}
	}
	if _, err = f.Write(b); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
