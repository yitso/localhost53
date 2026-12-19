//go:build linux || darwin

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/yitso/localhost53/internal/web"
	"golang.org/x/sys/unix"
)

var marker = map[string]string{"darwin": "localhost53 macOS resolver v1\n", "linux": "localhost53 Linux SNI v1\n"}[runtime.GOOS]

// The directory itself is the advisory lock. Do not adopt an existing directory
// with unrelated data, or touch a socket while its owner is running.
func lockState(dir string, create bool) (*os.File, error) {
	if create {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return nil, err
		}
	}
	file, err := os.OpenFile(dir, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_DIRECTORY, 0)
	if err != nil {
		return nil, err
	}
	if err = unix.Flock(int(file.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		file.Close()
		return nil, fmt.Errorf("state directory in use: %w", err)
	}
	if err = checkState(file, create); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func checkState(dir *os.File, create bool) error {
	fi, err := dir.Stat()
	if err != nil {
		return err
	}
	if fi.Mode().Perm() != 0700 || int(fi.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return errors.New("use a private, user-owned state directory (0700)")
	}
	path := filepath.Join(dir.Name(), "resolver.owner")
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return err
	}
	if create && len(entries) == 0 {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		_, err = f.WriteString(marker)
		return errors.Join(err, f.Close())
	}
	fi, err = os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() != int64(len(marker)) {
		return errors.New("unrecognized state directory, use an empty directory")
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != marker {
		return errors.New("invalid resolver owner marker")
	}
	return nil
}

func cleanSocket(dir string) error {
	return errors.Join(cleanOwnedSocket(dir, "resolver.sock"), cleanOwnedSocket(dir, "ethernet.sock"))
}
func cleanOwnedSocket(dir, name string) error {
	path := filepath.Join(dir, name)
	fi, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSocket == 0 || int(fi.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return errors.New("refusing to remove foreign status file")
	}
	return os.Remove(path)
}

// CLI status is local and read-only even with the Web console disabled.
func serveStatus(ln net.Listener, snapshot func() web.Snapshot, failed chan<- error) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				failed <- err
			}
			return
		}
		conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
		s := snapshot()
		s.Stats.Samples = nil
		_ = json.NewEncoder(conn).Encode(s)
		conn.Close()
	}
}
func printStatus(dir string) error {
	conn, err := net.DialTimeout("unix", filepath.Join(dir, "resolver.sock"), time.Second)
	if err != nil {
		return fmt.Errorf("resolver unavailable: %w", err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var s web.Snapshot
	if err = json.NewDecoder(io.LimitReader(conn, 8<<20)).Decode(&s); err != nil {
		return err
	}
	out := json.NewEncoder(os.Stdout)
	out.SetIndent("", "  ")
	return out.Encode(s)
}
