//go:build !darwin

package resolver

import "testing"

func TestDiscovery(t *testing.T) {
	got := resolvConf([]byte("nameserver 127.0.0.53\nnameserver 192.168.1.1\nnameserver ::1\n"))
	if len(got) != 1 || got[0].String() != "192.168.1.1:53" {
		t.Fatal(got)
	}
	got, found := linkAddresses([]linkServer{{Index: 3, Family: 2, Bytes: []byte{10, 1, 0, 1}}, {Index: 4, Family: 2, Bytes: []byte{10, 2, 0, 1}, Port: 5353}}, 4)
	if !found || len(got) != 1 || got[0].String() != "10.2.0.1:5353" {
		t.Fatal(got)
	}
}
