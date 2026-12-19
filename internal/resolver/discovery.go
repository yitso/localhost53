//go:build !darwin

package resolver

import (
	"context"
	"net"
	"net/netip"
	"os"
	"strings"

	"github.com/godbus/dbus/v5"
	"github.com/yitso/localhost53/internal/config"
)

func resolvConf(b []byte) []netip.AddrPort {
	var out []netip.AddrPort
	for _, line := range strings.Split(string(b), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "nameserver" {
			continue
		}
		ip, err := netip.ParseAddr(fields[1])
		if err == nil && config.ValidIP(ip) {
			out = append(out, netip.AddrPortFrom(ip, 53))
		}
	}
	return out
}

func discover(ctx context.Context, device string) []netip.AddrPort {
	if device == "" {
		for _, path := range []string{"/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"} {
			if b, err := os.ReadFile(path); err == nil {
				if addrs := resolvConf(b); len(addrs) > 0 {
					return addrs
				}
			}
		}
		return nil
	}
	link, err := net.InterfaceByName(device)
	if err != nil {
		return nil
	}
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil
	}
	defer conn.Close()
	get := func(service string, path dbus.ObjectPath, iface, key string, to any) bool {
		var v dbus.Variant
		err := conn.Object(service, path).CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", dbus.FlagNoAutoStart, iface, key).Store(&v)
		return err == nil && v.Store(to) == nil
	}
	const resolved = "org.freedesktop.resolve1"
	const base = "/org/freedesktop/resolve1"
	var servers []linkServer
	if get(resolved, base, resolved+".Manager", "DNSEx", &servers) {
		if ips, found := linkAddresses(servers, link.Index); found {
			return ips
		}
	}
	const nm = "org.freedesktop.NetworkManager"
	var dev, path dbus.ObjectPath
	err = conn.Object(nm, "/org/freedesktop/NetworkManager").CallWithContext(ctx, nm+".GetDeviceByIpIface", dbus.FlagNoAutoStart, device).Store(&dev)
	if err != nil || !get(nm, dev, nm+".Device", "Ip4Config", &path) || path == "/" {
		return nil
	}
	var records []map[string]dbus.Variant
	if !get(nm, path, nm+".IP4Config", "NameserverData", &records) {
		return nil
	}
	var out []netip.AddrPort
	for _, item := range records {
		addr, _ := item["address"].Value().(string)
		if ip, err := netip.ParseAddr(addr); err == nil && ip.Is4() {
			out = append(out, netip.AddrPortFrom(ip, 53))
		}
	}
	return out
}

type linkServer struct {
	Index, Family int32
	Bytes         []byte
	Port          uint16
	Name          string
}

func linkAddresses(in []linkServer, index int) ([]netip.AddrPort, bool) {
	var out []netip.AddrPort
	found := false
	for _, s := range in {
		if int(s.Index) != index {
			continue
		}
		found = true
		if s.Family != 2 || len(s.Bytes) != 4 || s.Name != "" || s.Port == 853 {
			continue
		}
		port := s.Port
		if port == 0 {
			port = 53
		}
		out = append(out, netip.AddrPortFrom(netip.AddrFrom4([4]byte(s.Bytes)), port))
	}
	return out, found
}
