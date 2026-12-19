//go:build linux || darwin

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/yitso/localhost53/internal/config"
	"github.com/yitso/localhost53/internal/netstack"
	"github.com/yitso/localhost53/internal/resolver"
	"github.com/yitso/localhost53/internal/web"
	"golang.org/x/net/netutil"
)

func planNative(c *config.Config) {
	fmt.Printf("Single-IP SNI on %s via %s, TCP TLS port %d, HTTP port %d (0 disabled), DNS %d. No aliases, routes or sysctl writes.\n", c.Server.Address.Addr(), c.Server.LAN, c.SNI.HTTPS, c.SNI.HTTP, c.DNS.Port)
	for _, e := range c.Egress {
		fmt.Printf("exit %s via %s\n", e.Name, e.Interface)
	}
}
func loadResolver(path string) (*config.Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := config.ParseMac(b)
	if err != nil {
		return nil, err
	}
	if enc := c.DNS.Encrypted; enc.Certificate != "" {
		if _, err = tls.LoadX509KeyPair(enc.Certificate, enc.PrivateKey); err != nil {
			return nil, err
		}
	}
	return c, nil
}

func checkHost(c *config.Config) error {
	link, err := net.InterfaceByName(c.Server.LAN)
	if err != nil {
		return err
	}
	addrs, err := link.Addrs()
	if err != nil {
		return err
	}
	found := false
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err == nil && p.Addr() == c.Server.Address.Addr() && p.Bits() <= c.Server.Address.Bits() {
			found = true
		}
	}
	if !found || link.Flags&net.FlagUp == 0 {
		return errors.New("configured DNS address is not active on the requested interface")
	}
	local, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	ips := map[netip.Addr]bool{}
	for _, a := range local {
		if p, err := netip.ParsePrefix(a.String()); err == nil && !p.Addr().IsLoopback() {
			ips[p.Addr()] = true
		}
	}
	for _, r := range c.DNS.Resolvers {
		if ips[r.Address.Addr()] {
			return fmt.Errorf("local DNS resolver %s", r.Name)
		}
		for _, ip := range r.Bootstrap {
			if ips[ip] {
				return fmt.Errorf("local DNS bootstrap %s", r.Name)
			}
		}
	}
	for _, up := range c.DNS.Upstream {
		if ips[up.Addr()] {
			return errors.New("local DNS upstream")
		}
	}
	return nil
}

type startFunc func(context.Context, *netstack.Gateway, string, chan<- error) (func(), error)

func runNative(ctx context.Context, c *config.Config, dir, path string, start startFunc) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	if !c.Userspace {
		if err := checkHost(c); err != nil {
			return err
		}
	}
	state, err := lockState(dir, true)
	if err != nil {
		return err
	}
	defer state.Close()
	if err = cleanSocket(dir); err != nil {
		return err
	}
	status, err := net.Listen("unix", filepath.Join(dir, "resolver.sock"))
	if err != nil {
		return err
	}
	defer status.Close()
	var mu sync.Mutex
	var lastError string
	var h *resolver.Handler
	var guest *netstack.Gateway
	var sweep <-chan time.Time
	failed := make(chan error, 12)
	if c.Userspace {
		guest, err = netstack.New(c, dir)
		if err != nil {
			return err
		}
		h = guest.DNS
		closeGuest, err := start(ctx, guest, dir, failed)
		if err != nil {
			return err
		}
		defer closeGuest()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		sweep = ticker.C

	} else {
		udp, tcp, err := listeners(c)
		if err != nil {
			return err
		}
		defer udp.Close()
		defer tcp.Close()
		var secure secureDNS
		defer secure.close()
		if err = secure.listen(c); err != nil {
			return err
		}
		h = resolver.NewResolver(c)
		if c.SNI.Enabled() {
			proxy := netstack.Proxy{DNS: h}
			lc := lanConfig(c)
			for _, port := range []uint16{c.SNI.HTTPS, c.SNI.HTTP} {
				if port == 0 {
					continue
				}
				addr := netip.AddrPortFrom(c.Server.Address.Addr(), port)
				ln, err := lc.Listen(ctx, "tcp4", addr.String())
				if err != nil {
					return err
				}
				defer ln.Close()
				limited := netutil.LimitListener(allowedListener{ln, c.Server}, 256)
				tlsPort := port == c.SNI.HTTPS
				go func() {
					if err := proxy.Serve(ctx, limited, tlsPort); err != nil && ctx.Err() == nil {
						failed <- err
					}
				}()
			}
		}
		defer serveDNS(ctx, udp, tcp, &secure, h, failed)()
		slog.Info("native DNS ready", "mode", c.AddressMode(), "dns", udp.LocalAddr().String(), "state", dir)
	}
	started := time.Now()
	serialize := func(fn func() error) error { mu.Lock(); defer mu.Unlock(); return fn() }
	apply := func(next *config.Config) error {
		if err := h.Reload(next); err != nil {
			return err
		}
		c = next
		lastError = ""
		return nil
	}
	reload := func() error {
		return serialize(func() error {
			next, err := loadResolver(path)
			if err == nil && next.Userspace != c.Userspace {
				err = errors.New("changing mode requires restart")
			}
			if err == nil && !next.Userspace {
				err = checkHost(next)
			}
			if err == nil {
				err = apply(next)
			}
			if err != nil {
				lastError = err.Error()
			}
			return err
		})
	}
	snapshot := func() web.Snapshot {
		mu.Lock()
		defer mu.Unlock()
		snap := web.Snapshot{AddressMode: c.AddressMode(), SNI: c.SNI, ResolverOnly: !c.Userspace && !c.SNI.Enabled(), Now: time.Now(), Started: started, Server: c.Server, DNS: c.DNS, AllowEdit: c.Web.AllowEdit, AllowReload: c.Web.AllowReload, Stats: h.Stats(), Resolvers: h.Health(), LastError: lastError}
		if guest != nil {
			_, bindings, stats := guest.Snapshot()
			snap.Userspace = &stats
			snap.Bindings = bindings
		}
		if guest != nil || c.SNI.Enabled() {
			snap.Rules = c.Rules
			snap.Gateway = c.Gateway
			for _, e := range c.Egress {
				x := web.Exit{Egress: e, Effective: e.Name}
				idx, err := netstack.Interface(e.Interface)
				if err != nil {
					x.Error = err.Error()
					x.Effective = ""
				}
				x.Index = idx
				snap.Exits = append(snap.Exits, x)
			}
		}
		return snap
	}
	if c.Web.Listen.IsValid() {
		ln, token, err := web.Listen(c.Web.Listen, dir)
		if err != nil {
			return err
		}
		defer ln.Close()
		defer func() {
			name := filepath.Join(dir, "web.token")
			if b, err := os.ReadFile(name); err == nil && string(b) == token+"\n" {
				os.Remove(name)
			}
		}()
		ui := web.Console{Config: h.Config, Snapshot: snapshot}
		if c.Web.AllowReload {
			ui.Reload = reload
		}
		if c.Web.AllowEdit {
			ui.Editor = &web.Editor{Path: path, Dir: dir, Parse: config.ParseResolver, Check: checkHost, Serialize: serialize, Apply: apply}
		}
		server := ui.Server(token)
		defer server.Close()
		go func() { failed <- server.Serve(ln) }()
	}
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, syscall.SIGHUP)
	defer signal.Stop(signals)
	go serveStatus(status, snapshot, failed)

	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-failed:
			return err
		case <-sweep:
			if err := guest.Sweep(); err != nil {
				return err
			}
		case <-signals:
			if err := reload(); err != nil {
				slog.Warn("reload failed", "error", err)
			}
		}
	}
}
