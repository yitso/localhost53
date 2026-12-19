package netstack

type Stats struct {
	Connected                    bool
	Active                       int
	TCP, UDP, Denied, DialErrors uint64
}
