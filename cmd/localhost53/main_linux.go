// Command localhost53 controls one gateway in the current network namespace.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	nl "github.com/vishvananda/netlink"
	"github.com/yitso/localhost53/internal/config"
	"github.com/yitso/localhost53/internal/dataplane"
	"github.com/yitso/localhost53/internal/fakeip"
	"github.com/yitso/localhost53/internal/resolver"
	"github.com/yitso/localhost53/internal/web"
	"golang.org/x/sys/unix"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	if err := execute(os.Args[1:]); err != nil {
		slog.Error("localhost53", "error", err)
		os.Exit(1)
	}
}

func execute(args []string) error {
	usage := errors.New("usage: localhost53 validate|plan|run --config FILE [--state-dir PATH] or localhost53 status|cleanup [--state-dir PATH]")
	if len(args) == 0 {
		return usage
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	path := f.String("config", "", "YAML configuration")
	reserved := f.String("confirm-reserved", "", "exact physical address range reserved by administrator")
	dir := f.String("state-dir", "/var/lib/localhost53", "persistent private state directory")
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return usage
	}
	_, nativeErr := os.Lstat(filepath.Join(*dir, "resolver.owner"))
	if nativeErr == nil {
		if args[0] == "status" {
			return printStatus(*dir)
		}
		if args[0] == "cleanup" {
			state, err := lockState(*dir, false)
			if err != nil {
				return err
			}
			defer state.Close()
			return cleanSocket(*dir)
		}
	}
	switch args[0] {
	case "status":
		j, err := dataplane.Read(*dir)
		if err != nil {
			return err
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(j)
	case "cleanup":
		k, err := dataplane.Open(*dir)
		if err != nil {
			return err
		}
		defer k.Close()
		return k.Cleanup()
	case "validate", "plan", "run":
	default:
		return usage
	}
	if *path == "" {
		return usage
	}
	c, err := config.Load(*path)
	if err != nil {
		return err
	}
	if enc := c.DNS.Encrypted; enc.Certificate != "" {
		if _, err := tls.LoadX509KeyPair(enc.Certificate, enc.PrivateKey); err != nil {
			return err
		}
	}
	switch args[0] {
	case "validate":
		fmt.Println("configuration valid")
		return nil
	case "plan":
		if c.SNI.Enabled() {
			planNative(c)
			return nil
		}
		fmt.Printf("nft table ip localhost53: classify, translate, guard, source, local on %s, mask %#x\n", c.Server.LAN, c.Server.Mask())
		if c.DNS.Enabled {
			fmt.Printf("UDP/TCP %s:53\n", c.Server.Address.Addr())
			if enc := c.DNS.Encrypted; enc.Certificate != "" {
				fmt.Printf("LAN DoT port %d, DoH port %d (0 disabled)\n", enc.DoTPort, enc.DoHPort)
			}
			for _, r := range c.DNS.Resolvers {
				fmt.Printf("resolver %s via %s, egress=%s fallback=%s\n", r.Name, r.Type, r.Egress, r.Fallback)
			}
		}
		if c.Web.Listen.IsValid() {
			fmt.Printf("Local Web UI http://%s (token %s/web.token, reload=%t, edit=%t)\n", c.Web.Listen, *dir, c.Web.AllowReload, c.Web.AllowEdit)
		}
		p := c.DNS.VIP
		if p.Mode == "routed" {
			fmt.Printf("Routed pool %s..%s (no aliases or ARP)\n", p.Start, p.End)
		} else if p.LAN() {
			fmt.Printf("ARP probe, then /32 aliases %s..%s\n", p.Start, p.End)
		}
		for _, e := range c.Egress {
			fmt.Printf("%s: interface %s rule %d mark %#x table %d default (gateway=%v direct=%t) + unreachable\n", e.Name, e.Interface, c.Server.Priority+e.ID, c.Server.Mark(e), e.Table, e.Gateway, e.Direct)
		}
		fmt.Printf("%d ordered rules, gateway=%t, default=%s, journal %s/state.json, no sysctl writes\n", len(c.Rules), c.Gateway.Enabled, c.Gateway.Default, *dir)
		return nil
	}
	if err := c.Confirm(*reserved); err != nil {
		return err
	}
	if c.SNI.Enabled() {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()
		return runNative(ctx, c, *dir, *path, nil)
	}
	if nativeErr == nil {
		return errors.New("use a separate state directory for kernel mode")
	}
	return run(c, *dir, *path)
}

func lanConfig(c *config.Config) net.ListenConfig {
	return net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var err error
		if e := raw.Control(func(fd uintptr) { err = unix.BindToDevice(int(fd), c.Server.LAN) }); e != nil {
			return e
		}
		return err
	}}
}

func run(c *config.Config, dir, path string) (result error) {
	k, err := dataplane.Open(dir)
	if err != nil {
		return err
	}
	defer k.Close()
	var udp net.PacketConn
	var tcp net.Listener
	if c.DNS.Enabled {
		udp, tcp, err = listeners(c)
		if err != nil {
			return err
		}
		defer udp.Close()
		defer tcp.Close()
	}
	var secure secureDNS
	defer secure.close()
	if err := secure.listen(c); err != nil {
		return err
	}
	if err := dataplane.CheckUpstreams(c); err != nil {
		return err
	}
	var console net.Listener
	var token string
	if c.Web.Listen.IsValid() {
		console, token, err = web.Listen(c.Web.Listen, dir)
		if err != nil {
			return err
		}
		defer console.Close()
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	reload := make(chan os.Signal, 1)
	signal.Notify(reload, syscall.SIGHUP)
	defer signal.Stop(reload)
	conflicts, err := dataplane.WatchLAN(ctx, c)
	if err != nil {
		return err
	}
	state, err := k.Start(c)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, k.Cleanup()) }()
	manager := fakeip.New(c, state, k)
	failed := make(chan error, 4)
	var h *resolver.Handler
	if c.DNS.Enabled {
		h = resolver.New(manager)
		h.SetRoute(func(name string) (resolver.Route, error) {
			j, _ := k.Snapshot()
			for _, e := range j.Config.Egress {
				if e.Name == name {
					if state, ok := j.Health[name]; ok && state.Error == "" {
						return resolver.Route{Device: e.Interface, Source: state.Source, Mark: j.Config.Server.Mark(e)}, nil
					}
				}
			}
			return resolver.Route{}, errors.New("unavailable DNS route")
		})
		defer serveDNS(ctx, udp, tcp, &secure, h, failed)()
	}
	apply := func(next *config.Config) error {
		if err := dataplane.CheckUpstreams(next); err != nil {
			return err
		}
		if h != nil {
			return h.Reload(next)
		}
		return manager.Reload(next)
	}
	type job struct {
		run    func() error
		result chan error
	}
	requests := make(chan job)
	serialize := func(fn func() error) error {
		res := make(chan error, 1)
		select {
		case requests <- job{fn, res}:
		case <-ctx.Done():
			return ctx.Err()
		}
		return <-res
	}
	applyPolicy := func() error {
		next, err := config.Load(path)
		if err == nil {
			err = apply(next)
		}
		if err != nil {
			k.Record(err)
			slog.Error("reload rejected", "error", err)
		} else {
			slog.Info("policy reloaded")
		}
		return err
	}
	if console != nil {
		started := time.Now()
		ui := &web.Console{
			Config: func() *config.Config { cfg, _ := manager.Snapshot(); return cfg },
			Snapshot: func() web.Snapshot {
				j, active := k.Snapshot()
				cfg := j.Config
				s := web.Snapshot{AddressMode: cfg.AddressMode(), Now: time.Now(), Started: started, Server: cfg.Server, DNS: cfg.DNS, Gateway: cfg.Gateway, Bindings: j.Bindings, Rules: cfg.Rules, LastError: j.Error, AllowReload: cfg.Web.AllowReload, AllowEdit: cfg.Web.AllowEdit}
				if h != nil {
					s.Stats = h.Stats()
					s.Resolvers = h.Health()
				}
				for _, e := range cfg.Egress {
					state := j.Health[e.Name]
					s.Exits = append(s.Exits, web.Exit{Egress: e, Index: state.Index, ActiveSource: state.Source, NextHop: state.Gateway, Effective: active[e.Name].Name, Error: state.Error})
				}
				return s
			},
		}
		if c.Web.AllowReload {
			ui.Reload = func() error { return serialize(applyPolicy) }
		}
		if c.Web.AllowEdit {
			ui.Editor = &web.Editor{Path: path, Dir: dir, Serialize: serialize, Apply: apply, Check: dataplane.CheckUpstreams}
		}
		server := ui.Server(token)
		defer server.Close()
		go func() {
			if err := server.Serve(console); err != nil && ctx.Err() == nil {
				slog.Warn("console stopped", "error", err)
			}
		}()
		slog.Info("local console", "address", c.Web.Listen.String())
	}
	links := make(chan nl.LinkUpdate, 32)
	addresses := make(chan nl.AddrUpdate, 32)
	routes := make(chan nl.RouteUpdate, 128)
	if err = nl.LinkSubscribe(links, ctx.Done()); err != nil {
		return err
	}
	if err = nl.AddrSubscribe(addresses, ctx.Done()); err != nil {
		return err
	}
	if err = nl.RouteSubscribe(routes, ctx.Done()); err != nil {
		return err
	}
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var dirty bool
	last := time.Now()
	slog.Info("ready", "lan", c.Server.LAN, "dns", c.DNS.Enabled, "gateway", c.Gateway.Enabled)
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-failed:
			return err
		case _, ok := <-links:
			if !ok {
				links = nil
			}
			dirty = true
		case _, ok := <-addresses:
			if !ok {
				addresses = nil
			}
			dirty = true
		case _, ok := <-routes:
			if !ok {
				routes = nil
			}
			dirty = true
		case conflict := <-conflicts:
			return conflict
		case <-reload:
			applyPolicy()
		case req := <-requests:
			req.result <- req.run()
		case <-tick.C:
			if dirty || time.Since(last) >= 5*time.Second {
				if err := k.Refresh(); err != nil {
					k.Record(err)
					if c.DNS.VIP.Enabled {
						return fmt.Errorf("VIP reconciliation: %w", err)
					}
					slog.Error("reconcile", "error", err)
				}
				last = time.Now()
				dirty = false
			}
			if err := manager.Sweep(); err != nil {
				k.Record(err)
				slog.Error("expiry", "error", err)
			}
		}
	}
}
