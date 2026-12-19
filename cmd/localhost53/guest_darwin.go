package main

import (
	"context"
	"net"
	"path/filepath"
	"time"

	"github.com/yitso/localhost53/internal/netstack"
)

func startGuest(ctx context.Context, guest *netstack.Gateway, dir string, failed chan<- error) (func(), error) {
	c, _, _ := guest.Snapshot()
	if err := netstack.CheckNetwork(c); err != nil {
		return nil, err
	}
	var ln net.Listener
	var err error
	if c.Bridge == nil {
		ln, err = net.Listen("unix", filepath.Join(dir, "ethernet.sock"))
		if err != nil {
			return nil, err
		}
	}
	session, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		var err error
		if ln == nil {
			err = guest.ServeBridge(session)
		} else {
			err = guest.Serve(session, ln)
		}
		if session.Err() == nil {
			failed <- err
		}
	}()
	go guest.DNS.Monitor(session)
	go func() {
		tick := time.NewTicker(2 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-session.Done():
				return
			case <-tick.C:
				if err := netstack.CheckNetwork(c); err != nil {
					failed <- err
					return
				}
			}
		}
	}()
	return func() {
		stop()
		if ln != nil {
			ln.Close()
		}
		<-done
		guest.DNS.Close()
	}, nil
}
