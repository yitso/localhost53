// macOS uses ordinary sockets without a privileged helper or host network changes.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/yitso/localhost53/internal/config"
	"github.com/yitso/localhost53/internal/resolver"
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
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	path := fs.String("config", "", "macOS YAML")
	reserved := fs.String("confirm-reserved", "", "exact physical addresses already reserved by administrator")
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
		if c.SNI.Enabled() {
			planNative(c)
			return nil
		}
		if c.Userspace {
			fmt.Printf("Address mode %s, pool %s..%s\n", c.AddressMode(), c.DNS.VIP.Start, c.DNS.VIP.End)
			if c.Bridge != nil {
				fmt.Printf("External Ethernet socket %s on %s, reserve %s before enabling\n", c.Bridge.Socket, c.Bridge.Interface, c.Reservation())
			}
			if c.Bridge == nil {
				fmt.Println("Isolated Ethernet socket", filepath.Join(*dir, "ethernet.sock"))
			}
			fmt.Printf("Guest DNS %s:53, clients %v, default egress %s. No host network changes.\n", c.Server.Address.Addr(), c.Server.Clients, c.Gateway.Default)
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

	if err := c.Confirm(*reserved); err != nil {
		return err
	}
	return runNative(ctx, c, *dir, *path, startGuest)
}

func lanConfig(c *config.Config) net.ListenConfig {
	return net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error { return resolver.BoundInterface(c.Server.LAN, raw) }}
}
