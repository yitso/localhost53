package dataplane

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	nl "github.com/vishvananda/netlink"
	"github.com/yitso/localhost53/internal/config"
	"golang.org/x/sys/unix"
)

func address(ip net.IP) netip.Addr { a, _ := netip.AddrFromSlice(ip); return a.Unmap() }
func sysctl(name string, allowed ...string) error {
	data, err := os.ReadFile("/proc/sys/net/ipv4/" + name)
	if err != nil {
		return err
	}
	for _, v := range allowed {
		if strings.TrimSpace(string(data)) == v {
			return nil
		}
	}
	return fmt.Errorf("require net.ipv4.%s in %v", strings.ReplaceAll(name, "/", "."), allowed)
}

func host(c *config.Config, owner string) (nl.Link, []netip.Addr, error) {
	s, p := c.Server, c.DNS.VIP
	lan, err := nl.LinkByName(s.LAN)
	if err != nil {
		return nil, nil, err
	}
	if lan.Attrs().Flags&net.FlagUp == 0 {
		return nil, nil, fmt.Errorf("LAN down")
	}
	for _, k := range []string{"all", s.LAN} {
		if err := sysctl("conf/"+k+"/send_redirects", "0"); err != nil {
			return nil, nil, err
		}
	}
	if err := sysctl("ip_forward", "1"); err != nil {
		return nil, nil, err
	}
	if p.Enabled {
		routes, err := nl.RouteListFiltered(nl.FAMILY_V4, &nl.Route{}, nl.RT_FILTER_TABLE)
		if err != nil {
			return nil, nil, err
		}
		for _, r := range routes {
			if r.Dst != nil {
				n, e := netip.ParsePrefix(r.Dst.String())
				if e != nil {
					return nil, nil, e
				}
				if p.LAN() && (n.Bits() > s.Address.Bits() || n.Bits() == s.Address.Bits() && r.LinkIndex != lan.Attrs().Index) && p.Overlaps(n) && r.Table != unix.RT_TABLE_LOCAL {
					return nil, nil, fmt.Errorf("LAN pool overlaps host route %s", n)
				}
				if !p.LAN() && n.Bits() > 0 && p.Overlaps(n) {
					return nil, nil, fmt.Errorf("routed pool conflicts with host route %s in table %d", n, r.Table)
				}
			}
			if p.Contains(address(r.Gw)) {
				return nil, nil, fmt.Errorf("pool contains existing LAN next hop %s", r.Gw)
			}
		}
	}
	as, err := nl.AddrList(nil, nl.FAMILY_V4)
	if err != nil {
		return nil, nil, err
	}
	hasLAN := false
	held := map[netip.Addr]bool{}
	for _, a := range as {
		ip := address(a.IP)
		if a.LinkIndex == lan.Attrs().Index && a.IPNet.String() == s.Address.String() {
			hasLAN = true
		}
		if err := checkLocalDNS(c, ip); err != nil {
			return nil, nil, err
		}
		for _, e := range c.Egress {
			if e.Gateway == ip || e.Probe.Addr() == ip {
				return nil, nil, fmt.Errorf("local gateway or probe: %s", ip)
			}
		}
		if n, e := netip.ParsePrefix(a.IPNet.String()); e == nil && p.Overlaps(n) && (!p.LAN() || a.LinkIndex != lan.Attrs().Index) {
			return nil, nil, fmt.Errorf("pool overlaps local interface %s", n)
		}
		if p.Contains(ip) {
			if !p.LAN() || owner == "" || a.LinkIndex != lan.Attrs().Index || a.Label != alias(s, owner) || a.IPNet.String() != ip.String()+"/32" {
				return nil, nil, fmt.Errorf("local address conflict %s", ip)
			}
			held[ip] = true
		}
	}
	if !hasLAN {
		return nil, nil, fmt.Errorf("missing configured LAN address %s", s.Address)
	}
	var missing []netip.Addr
	for ip := p.Start; p.Contains(ip); ip = ip.Next() {
		if p.LAN() && !held[ip] {
			missing = append(missing, ip)
		}
	}
	return lan, missing, nil
}

func alias(s config.Server, owner string) string { return s.LAN + ":" + owner[:2] }

// Probe only the explicitly reserved pool, with an unspecified sender IPv4.
// A reply, an announcement or a concurrent probe aborts the entire batch.
func probeARP(link nl.Link, ips []netip.Addr) error {
	return checkARP(context.Background(), link, ips, nil)
}

// WatchLAN is armed before installing any alias. A later conflict aborts
// the service so normal cleanup withdraws only our own network resources.
func WatchLAN(ctx context.Context, c *config.Config) (<-chan error, error) {
	p := c.DNS.VIP
	if !p.LAN() {
		return nil, nil
	}
	link, err := nl.LinkByName(c.Server.LAN)
	if err != nil {
		return nil, err
	}
	var ips []netip.Addr
	for ip := p.Start; p.Contains(ip); ip = ip.Next() {
		ips = append(ips, ip)
	}
	result := make(chan error, 1)
	ready := make(chan struct{})
	go func() { result <- checkARP(ctx, link, ips, ready) }()
	select {
	case err := <-result:
		return nil, err
	case <-ready:
		return result, nil
	}
}

func checkARP(ctx context.Context, link nl.Link, ips []netip.Addr, ready chan struct{}) error {
	watch := ready != nil
	if len(ips) == 0 {
		return nil
	}
	a := link.Attrs()
	mac := a.HardwareAddr
	if len(mac) != 6 || a.Flags&net.FlagBroadcast == 0 {
		return fmt.Errorf("VIP mode needs Ethernet ARP")
	}
	proto := uint16(0x0608)
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(proto))
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	to := &unix.SockaddrLinklayer{Protocol: proto, Ifindex: a.Index, Halen: 6, Addr: [8]byte{255, 255, 255, 255, 255, 255}}
	if err := unix.Bind(fd, &unix.SockaddrLinklayer{Protocol: proto, Ifindex: a.Index}); err != nil {
		return err
	}
	wanted := map[netip.Addr]bool{}
	pkt := make([]byte, 28)
	copy(pkt, []byte{0, 1, 8, 0, 6, 4, 0, 1})
	copy(pkt[8:], mac)
	buf := make([]byte, 128)
	for _, ip := range ips {
		wanted[ip] = true
	}
	if watch {
		close(ready)
	}
	for round := 0; watch || round < 3; round++ {
		if !watch {
			for _, ip := range ips {
				copy(pkt[24:], ip.AsSlice())
				if err := unix.Sendto(fd, pkt, 0, to); err != nil {
					return err
				}
			}
		}
		deadline := time.Now().Add(time.Second)
		for watch || time.Now().Before(deadline) {
			if ctx.Err() != nil {
				return nil
			}
			poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
			n, err := unix.Poll(poll, 100)
			if err == unix.EINTR {
				continue
			}
			if err != nil {
				return err
			}
			if n == 0 {
				continue
			}
			if poll[0].Revents&unix.POLLIN == 0 {
				return fmt.Errorf("ARP monitor stopped")
			}
			n, _, err = unix.Recvfrom(fd, buf, unix.MSG_DONTWAIT)
			if err != nil {
				return err
			}
			if n < 28 || !bytes.Equal(buf[:6], pkt[:6]) || bytes.Equal(buf[8:14], mac) {
				continue
			}
			sender := netip.AddrFrom4([4]byte(buf[14:18]))
			if sender.IsUnspecified() && binary.BigEndian.Uint16(buf[6:]) == 1 {
				sender = netip.AddrFrom4([4]byte(buf[24:28]))
			}
			if wanted[sender] {
				return fmt.Errorf("ARP conflict for %s", sender)
			}
		}
	}
	return nil
}

func attach(lan nl.Link, ips []netip.Addr, label string) error {
	for _, ip := range ips {
		if err := nl.AddrAdd(lan, &nl.Addr{IPNet: &net.IPNet{IP: ip.AsSlice(), Mask: net.CIDRMask(32, 32)}, Label: label, Flags: unix.IFA_F_NOPREFIXROUTE}); err != nil {
			return err
		}
	}
	return nil
}

// CheckUpstreams also runs on policy edits, before publishing any changes.
func CheckUpstreams(c *config.Config) error {
	as, err := nl.AddrList(nil, nl.FAMILY_V4)
	if err != nil {
		return err
	}
	for _, a := range as {
		if err := checkLocalDNS(c, address(a.IP)); err != nil {
			return err
		}
	}
	return nil
}

func checkLocalDNS(c *config.Config, ip netip.Addr) error {
	for _, up := range c.DNS.Upstream {
		if up.Addr() == ip {
			return fmt.Errorf("local upstream: %s", ip)
		}
	}
	for _, r := range c.DNS.Resolvers {
		if r.Address.Addr() == ip || slices.Contains(r.Bootstrap, ip) {
			return fmt.Errorf("local DNS server for %s", r.Name)
		}
	}
	return nil
}
