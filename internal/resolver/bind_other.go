//go:build !linux && !darwin

package resolver

import (
	"errors"
	"syscall"
)

func (r Route) control(_, _ string, raw syscall.RawConn) error {
	if r.Device != "" || r.Mark != 0 {
		return errors.New("DNS interface routing requires Linux")
	}
	return nil
}
