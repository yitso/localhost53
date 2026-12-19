package resolver

import (
	"bufio"
	"context"
	"net"
	"os/exec"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

type mockDevice struct{}

func (mockDevice) GetDeviceByIpIface(name string) (dbus.ObjectPath, *dbus.Error) {
	if name != "lo" {
		return "/", dbus.NewError("org.example.NoDevice", nil)
	}
	return "/device", nil
}

type mockProperty struct {
	iface, key string
	value      any
}

func (p mockProperty) Get(iface, key string) (dbus.Variant, *dbus.Error) {
	if iface != p.iface || key != p.key {
		return dbus.Variant{}, dbus.NewError("org.example.NoProperty", nil)
	}
	return dbus.MakeVariant(p.value), nil
}

// Use a private bus and real D-Bus type marshalling. No access to host services.
func TestLinkDNSDiscovery(t *testing.T) {
	daemon, err := exec.LookPath("dbus-daemon")
	if err != nil {
		t.Skip("install dbus-daemon for per-link discovery test")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, daemon, "--session", "--nofork", "--print-address=1", "--address=unix:tmpdir="+t.TempDir())
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); cmd.Wait() }()
	scanner := bufio.NewScanner(stdout)
	if !scanner.Scan() || scanner.Text() == "" {
		t.Fatal("private D-Bus did not start")
	}
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", scanner.Text())
	bus, err := dbus.ConnectSystemBus()
	if err != nil {
		t.Fatal(err)
	}
	defer bus.Close()
	const nm = "org.freedesktop.NetworkManager"
	const resolved = "org.freedesktop.resolve1"
	for _, name := range []string{nm, resolved} {
		if reply, err := bus.RequestName(name, dbus.NameFlagDoNotQueue); err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
			t.Fatal(name, reply, err)
		}
	}
	if err := bus.Export(mockDevice{}, "/org/freedesktop/NetworkManager", nm); err != nil {
		t.Fatal(err)
	}
	property := func(path dbus.ObjectPath, p mockProperty) {
		t.Helper()
		if err := bus.Export(p, path, "org.freedesktop.DBus.Properties"); err != nil {
			t.Fatal(err)
		}
	}
	property("/device", mockProperty{nm + ".Device", "Ip4Config", dbus.ObjectPath("/ip4")})
	property("/ip4", mockProperty{nm + ".IP4Config", "NameserverData", []map[string]dbus.Variant{{"address": dbus.MakeVariant("192.0.2.9")}}})
	check := func(want string) {
		t.Helper()
		got := discover(ctx, "lo")
		if len(got) != 1 || got[0].String() != want {
			t.Fatalf("got %v, want %s", got, want)
		}
	}
	check("192.0.2.9:53")
	link, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	property("/org/freedesktop/resolve1", mockProperty{resolved + ".Manager", "DNSEx", []linkServer{{Index: int32(link.Index), Family: 2, Bytes: []byte{192, 0, 2, 11}, Port: 5353}}})
	check("192.0.2.11:5353")
}
