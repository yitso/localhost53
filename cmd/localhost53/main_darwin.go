// macOS uses ordinary sockets without a privileged helper or host network changes.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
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
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	if err := execute(os.Args[1:]); err != nil {
		slog.Error("localhost53", "error", err)
		os.Exit(1)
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

func execute(args []string) error {
	usage := errors.New("usage: localhost53 validate|plan|run --config FILE [--state-dir PATH] or localhost53 status|cleanup [--state-dir PATH]")
	if len(args) == 0 {
		return usage
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	path := fs.String("config", "", "macOS YAML")
	dir := fs.String("state-dir", "", "private state directory")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usage
	}
	if *dir == "" {
		root, err := os.UserConfigDir()
		if err != nil {
			return err
		}
		*dir = filepath.Join(root, "localhost53")
	}
	switch args[0] {
	case "status":
		return printStatus(*dir)
	case "cleanup":
		state, err := lockState(*dir, false)
		if os.IsNotExist(err) {
			return nil
		}
		if err != nil {
			return err
		}
		defer state.Close()
		return cleanSocket(*dir)
	case "validate", "plan", "run":
	default:
		return usage
	}
	if *path == "" {
		return usage
	}
	c, err := loadResolver(*path)
	if err != nil {
		return err
	}
	switch args[0] {
	case "validate":
		fmt.Println("macOS configuration valid")
		return nil
	case "plan":
		if c.Userspace {
			fmt.Printf("Experimental macOS userspace gateway on %s, guest DNS %s:53, client %s, default egress %s. No host network changes.\n", filepath.Join(*dir, "ethernet.sock"), c.Server.Address.Addr(), c.Server.Clients[0], c.Gateway.Default)
			for _, e := range c.Egress {
				fmt.Printf("exit %s via %s\n", e.Name, e.Interface)
			}
			return nil
		}
		fmt.Printf("macOS DNS only. No system DNS, address, route, PF or sysctl changes.\nUDP/TCP %s on %s, DoT %d, DoH %d (0 disabled)\n", netip.AddrPortFrom(c.Server.Address.Addr(), c.DNS.Port), c.Server.LAN, c.DNS.Encrypted.DoTPort, c.DNS.Encrypted.DoHPort)
		fmt.Printf("Private state %s, default resolver %s, %d DNS rules\n", *dir, c.DNS.DefaultResolver, len(c.DNS.DNSRules))
		for _, r := range c.DNS.Resolvers {
			fmt.Printf("%s via %s, interface=%s fallback=%s\n", r.Name, r.Type, r.Interface, r.Fallback)
		}
		for _, r := range c.DNS.Upstream {
			fmt.Println("upstream", r)
		}
		if c.Web.Listen.IsValid() {
			fmt.Printf("Local console http://%s (edit=%t, reload=%t)\n", c.Web.Listen, c.Web.AllowEdit, c.Web.AllowReload)
		}
		return nil
	}
	if os.Geteuid() == 0 {
		return errors.New("run the macOS service as an ordinary user without sudo")
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	return runNative(ctx, c, *dir, *path)
}

func lanConfig(c *config.Config) net.ListenConfig {
	return net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error { return resolver.BoundInterface(c.Server.LAN, raw) }}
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

func runNative(ctx context.Context, c *config.Config, dir, path string) error {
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
	failed := make(chan error, 6)
	if c.Userspace {
		guest, err = netstack.New(c, dir)
		if err != nil {
			return err
		}
		h = guest.DNS
		eth, err := net.Listen("unix", filepath.Join(dir, "ethernet.sock"))
		if err != nil {
			return err
		}
		defer eth.Close()
		session, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); failed <- guest.Serve(session, eth) }()
		go h.Monitor(session)
		defer func() { stop(); <-done; h.Close() }()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		sweep = ticker.C
		slog.Info("experimental macOS userspace gateway ready", "ethernet", eth.Addr().String())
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
		defer serveDNS(ctx, udp, tcp, &secure, h, failed)()
		slog.Info("macOS resolver ready", "dns", udp.LocalAddr().String(), "state", dir)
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
		snap := web.Snapshot{ResolverOnly: !c.Userspace, Now: time.Now(), Started: started, Server: c.Server, DNS: c.DNS, AllowEdit: c.Web.AllowEdit, AllowReload: c.Web.AllowReload, Stats: h.Stats(), Resolvers: h.Health(), LastError: lastError}
		if guest != nil {
			_, bindings, stats := guest.Snapshot()
			snap.Userspace = &stats
			snap.Bindings = bindings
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
