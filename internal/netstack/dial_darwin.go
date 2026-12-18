package netstack

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"

	"github.com/yitso/localhost53/internal/resolver"
)

// Only existing macOS sockets leave the virtual network. Bind each explicitly
// selected interface before connect, without a fallback to host routing.
func hostDial(ctx context.Context, network string, target netip.AddrPort, dev string) (net.Conn, error) {
	if !public(target.Addr()) && !synthetic(target.Addr(), dev) {
		return nil, errors.New("non-public destination")
	}
	local, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	for _, a := range local {
		if ip, ok := a.(*net.IPNet); ok && ip.IP.Equal(target.Addr().AsSlice()) {
			return nil, errors.New("host address")
		}
	}
	d := net.Dialer{}
	if dev != "system" {
		if _, err := Interface(dev); err != nil {
			return nil, err
		}
		d.Control = func(_, _ string, raw syscall.RawConn) error { return resolver.BoundInterface(dev, raw) }
	}
	return d.DialContext(ctx, network, target.String())
}
