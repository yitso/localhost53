package netstack

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	"github.com/yitso/localhost53/internal/config"
	"golang.org/x/net/route"
)

// Inspect the routing table without creating interfaces or changing routes.
// Only the bridge's existing connected LAN route may cover its LAN claims.
func CheckNetwork(c *config.Config) error {
	p := c.DNS.VIP
	if c.Bridge == nil && !p.Enabled {
		return nil
	}
	index := 0
	if b := c.Bridge; b != nil {
		link, err := net.InterfaceByName(b.Interface)
		if err != nil {
			return err
		}
		as, err := link.Addrs()
		if err != nil {
			return err
		}
		mac, _ := net.ParseMAC(b.MAC)
		if link.Flags&net.FlagUp == 0 || link.Flags&net.FlagBroadcast == 0 || len(link.HardwareAddr) != 6 || string(mac) == string(link.HardwareAddr) {
			return errors.New("bridge requires a live Ethernet interface and a separate MAC")
		}
		for _, a := range as {
			if n, err := netip.ParsePrefix(a.String()); err == nil && n.Masked() == c.Server.Address.Masked() {
				index = link.Index
			}
		}
		if index == 0 {
			return errors.New("bridge subnet must match the configured host interface")
		}
	}
	local, err := net.InterfaceAddrs()
	if err != nil {
		return err
	}
	for _, a := range local {
		n, err := netip.ParsePrefix(a.String())
		if err != nil || !n.Addr().Is4() {
			continue
		}
		if p.Contains(n.Addr()) || c.Bridge != nil && (n.Addr() == c.Server.Address.Addr() || c.Server.Allowed(n.Addr())) || (p.Mode == "routed" || c.Bridge == nil) && p.Overlaps(n) {
			return fmt.Errorf("conflict with host interface %s", n)
		}
	}
	rib, err := route.FetchRIB(syscall.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return err
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return err
	}
	// A disconnected test peer may coexist with an aggregate RFC1918
	// bypass via the physical default gateway. Never exempt tunnel routes,
	// narrower routes, or an externally bridged routed pool.
	defaults := map[int][4]byte{}
	if c.Bridge == nil && p.Mode == "routed" {
		for _, msg := range msgs {
			r, ok := msg.(*route.RouteMessage)
			if !ok || r.Flags&syscall.RTF_GATEWAY == 0 {
				continue
			}
			dst, ok := r.Addrs[syscall.RTAX_DST].(*route.Inet4Addr)
			if !ok || dst.IP != [4]byte{} {
				continue
			}
			if mask, ok := r.Addrs[syscall.RTAX_NETMASK].(*route.Inet4Addr); ok && mask.IP != [4]byte{} {
				continue
			}
			gw, ok := r.Addrs[syscall.RTAX_GATEWAY].(*route.Inet4Addr)
			if link, e := net.InterfaceByIndex(r.Index); ok && e == nil && link.Flags&net.FlagBroadcast != 0 {
				defaults[r.Index] = gw.IP
			}
		}
	}
	for _, msg := range msgs {
		r, ok := msg.(*route.RouteMessage)
		if !ok {
			continue
		}
		dst, ok := r.Addrs[syscall.RTAX_DST].(*route.Inet4Addr)
		if !ok {
			continue
		}
		if gw, ok := r.Addrs[syscall.RTAX_GATEWAY].(*route.Inet4Addr); ok && claim(c, netip.AddrFrom4(gw.IP)) {
			return errors.New("pool overlaps a host next hop")
		}
		bits := 32
		if mask, ok := r.Addrs[syscall.RTAX_NETMASK].(*route.Inet4Addr); ok {
			size, width := net.IPMask(mask.IP[:]).Size()
			if width != 32 {
				return errors.New("unrecognized IPv4 route mask")
			}
			bits = size
		}
		n := netip.PrefixFrom(netip.AddrFrom4(dst.IP), bits).Masked()
		if bits == 0 || n.Addr().IsUnspecified() && bits == 32 {
			continue
		}
		if gw, ok := r.Addrs[syscall.RTAX_GATEWAY].(*route.Inet4Addr); ok && defaults[r.Index] == gw.IP && gw.IP != [4]byte{} {
			switch n.String() {
			case "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16":
				continue
			}
		}
		// The connected LAN route wins over a wider split default.
		if (p.LAN() || !p.Overlaps(n)) && n.Bits() < c.Server.Address.Bits() && n.Contains(c.Server.Address.Addr()) {
			continue
		}
		if !n.Addr().IsPrivate() && n.Bits() < 8 {
			continue
		}
		if c.Bridge != nil && n == c.Server.Address.Masked() && r.Index == index && r.Flags&syscall.RTF_GATEWAY == 0 {
			continue
		}
		if c.Bridge != nil && bits == 32 && index == r.Index && r.Flags&syscall.RTF_LLINFO != 0 {
			if ll, ok := r.Addrs[syscall.RTAX_GATEWAY].(*route.LinkAddr); ok && string(ll.Addr) == linkMAC(c) {
				continue
			}
		}
		if p.Overlaps(n) || c.Bridge != nil && n.Contains(c.Server.Address.Addr()) {
			return fmt.Errorf("conflict with macOS route %s", n)
		}
	}
	return nil
}

func claim(c *config.Config, ip netip.Addr) bool {
	return c.DNS.VIP.Contains(ip) || c.Bridge != nil && ip == c.Server.Address.Addr()
}
func linkMAC(c *config.Config) string {
	if c.Bridge == nil {
		return gatewayMAC
	}
	mac, _ := net.ParseMAC(c.Bridge.MAC)
	return string(mac)
}
func clientMAC(c *config.Config, ip netip.Addr) string {
	if c.Bridge == nil {
		return guestMAC
	}
	mac, _ := net.ParseMAC(c.Bridge.Clients[ip])
	return string(mac)
}

// Claims and simultaneous probes must be detected even from unlisted hosts.
func conflict(c *config.Config, b []byte) error {
	if c.Bridge == nil || len(b) < 34 || string(b[6:12]) == linkMAC(c) {
		return nil
	}
	var ip netip.Addr
	switch binary.BigEndian.Uint16(b[12:14]) {
	case 0x806:
		if len(b) < 42 {
			return nil
		}
		ip = netip.AddrFrom4([4]byte(b[28:32]))
		if ip.IsUnspecified() {
			ip = netip.AddrFrom4([4]byte(b[38:42]))
		}
	case 0x800:
		ip = netip.AddrFrom4([4]byte(b[26:30]))
	}
	if ip == c.Server.Address.Addr() || c.DNS.VIP.LAN() && c.DNS.VIP.Contains(ip) {
		return fmt.Errorf("LAN address conflict for %s, stopping bridge", ip)
	}
	return nil
}

func readFrame(conn net.Conn) ([]byte, error) {
	var size [4]byte
	if n, err := io.ReadFull(conn, size[:]); err != nil {
		if n != 0 {
			return nil, errors.New("partial frame header")
		}
		return nil, err
	}
	n := binary.BigEndian.Uint32(size[:])
	if n < 14 || n > maxFrame {
		return nil, errors.New("invalid Ethernet frame length")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(conn, b); err != nil {
		return nil, errors.New("partial Ethernet frame")
	}
	return b, nil
}

// Confirm the configured LAN responds before treating silence as useful.
// Only use ARP probes with sender IP 0.0.0.0. Do not claim any address yet.
func preflight(conn net.Conn, c *config.Config) error {
	b := c.Bridge
	mac := linkMAC(c)
	list := []netip.Addr{b.Witness, c.Server.Address.Addr()}
	for p, ip := c.DNS.VIP, c.DNS.VIP.Start; p.LAN() && p.Contains(ip); ip = ip.Next() {
		list = append(list, ip)
	}
	frame := make([]byte, 4+60)
	binary.BigEndian.PutUint32(frame, 60)
	copy(frame[4:], []byte{255, 255, 255, 255, 255, 255})
	copy(frame[10:], mac)
	copy(frame[16:], []byte{8, 6, 0, 1, 8, 0, 6, 4, 0, 1})
	copy(frame[26:], mac)
	observed := false
	for round := 0; round < 3; round++ {
		if err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
			return err
		}
		for _, ip := range list {
			copy(frame[42:], ip.AsSlice())
			if n, err := conn.Write(frame); err != nil || n != len(frame) {
				return errors.New("ARP probe write failed")
			}
		}
		until := time.Now().Add(time.Second)
		if err := conn.SetReadDeadline(until); err != nil {
			return err
		}
		for time.Now().Before(until) {
			f, err := readFrame(conn)
			if errors.Is(err, os.ErrDeadlineExceeded) {
				break
			}
			if err != nil {
				return err
			}
			if err := conflict(c, f); err != nil {
				return err
			}
			if len(f) >= 42 && binary.BigEndian.Uint16(f[12:14]) == 0x806 && binary.BigEndian.Uint16(f[20:22]) == 2 && string(f[:6]) == mac && netip.AddrFrom4([4]byte(f[28:32])) == b.Witness {
				observed = true
			}
		}
	}
	if !observed {
		return errors.New("no ARP reply from LAN witness, refusing address claims")
	}
	return conn.SetDeadline(time.Time{})
}

func (g *Gateway) ServeBridge(ctx context.Context) error {
	c, _, _ := g.Snapshot()
	b := c.Bridge
	info, err := os.Lstat(b.Socket)
	if err != nil {
		return err
	}
	uid := int(info.Sys().(*syscall.Stat_t).Uid)
	if info.Mode()&os.ModeSocket == 0 || uid != 0 && uid != os.Geteuid() || info.Mode().Perm()&0002 != 0 {
		return errors.New("expected a trusted local bridge socket")
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", b.Socket)
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if err := preflight(conn, c); err != nil {
		return err
	}
	if err := CheckNetwork(c); err != nil {
		return err
	}
	err = g.session(ctx, conn)
	if ctx.Err() != nil {
		return nil
	}
	if err == nil {
		return errors.New("bridge stopped")
	}
	return err
}
