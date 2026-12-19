package resolver

import (
	"errors"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// BoundInterface constrains one IPv4 socket, including incoming DNS sockets.
// Failure is terminal for this attempt. Never retry on an unbound socket.
func BoundInterface(name string, raw syscall.RawConn) error {
	link, err := net.InterfaceByName(name)
	if err != nil {
		return err
	}
	if link.Index <= 0 || link.Flags&net.FlagUp == 0 {
		return errors.New("DNS interface unavailable")
	}
	var sockErr error
	if err = raw.Control(func(fd uintptr) { sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, link.Index) }); err != nil {
		return err
	}
	return sockErr
}
func (r Route) control(_, _ string, raw syscall.RawConn) error {
	if r.Mark != 0 {
		return errors.New("macOS does not support Linux packet marks")
	}
	if r.Device == "" {
		return nil
	}
	return BoundInterface(r.Device, raw)
}
