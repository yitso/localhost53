package resolver

import (
	"golang.org/x/sys/unix"
	"syscall"
)

func (r Route) control(_, _ string, raw syscall.RawConn) error {
	var err error
	if e := raw.Control(func(fd uintptr) {
		if r.Device != "" {
			err = unix.BindToDevice(int(fd), r.Device)
		}
		if err == nil && r.Mark != 0 {
			err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(r.Mark))
		}
	}); e != nil {
		return e
	}
	return err
}

func BoundInterface(name string, raw syscall.RawConn) error {
	return (Route{Device: name}).control("", "", raw)
}
