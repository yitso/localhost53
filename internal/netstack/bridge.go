package netstack

import (
	"context"
	"io"
	"net"
	"time"
)

// A single idle timer covers both directions. A TCP FIN leaves the reverse
// stream open. UDP keeps datagram boundaries including empty datagrams.
func bridge(ctx context.Context, a, b net.Conn, stream bool) {
	idle := 30 * time.Second
	if stream {
		idle = 5 * time.Minute
	}
	closeBoth := func() { a.Close(); b.Close() }
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	timer := time.AfterFunc(idle, closeBoth)
	defer timer.Stop()
	copyOne := func(dst, src net.Conn) {
		buf := make([]byte, 65535)
		for {
			n, err := src.Read(buf)
			if n > 0 || (!stream && err == nil) {
				timer.Reset(idle)
				if sent, e := dst.Write(buf[:n]); e != nil || sent != n {
					break
				}
			}
			if err != nil {
				if stream && err == io.EOF {
					if half, ok := dst.(interface{ CloseWrite() error }); ok && half.CloseWrite() == nil {
						return
					}
				}
				break
			}
		}
		closeBoth()
	}
	done := make(chan struct{})
	go func() { defer close(done); copyOne(a, b) }()
	copyOne(b, a)
	<-done
}
