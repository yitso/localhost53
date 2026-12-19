package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStateOwnership(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(dir, "web.token")
	if err := os.WriteFile(foreign, []byte("not ours"), 0600); err != nil {
		t.Fatal(err)
	}
	if f, err := lockState(dir, true); err == nil {
		f.Close()
		t.Fatal("adopted unrelated directory")
	}
	if b, _ := os.ReadFile(foreign); string(b) != "not ours" {
		t.Fatal("foreign token overwritten")
	}
	private := filepath.Join(dir, "private")
	f, err := lockState(private, true)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err = os.Symlink(foreign, filepath.Join(private, "resolver.sock")); err != nil {
		t.Fatal(err)
	}
	if err = execute([]string{"cleanup", "--state-dir", private}); err == nil {
		t.Fatal("deleted symlink")
	}
	if _, err = os.Lstat(filepath.Join(private, "resolver.sock")); err != nil {
		t.Fatal(err)
	}
	if err = os.Chmod(private, 0755); err != nil {
		t.Fatal(err)
	}
	if f, err = lockState(private, true); err == nil {
		f.Close()
		t.Fatal("accepted public directory")
	}
}
