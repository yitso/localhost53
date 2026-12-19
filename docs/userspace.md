# Experimental macOS userspace gateway

The [mode guide](address-modes.md) covers single IP, routed pools and the
optional external Ethernet bridge. These instructions use the isolated
profile with one trusted virtual Ethernet peer on the same Mac. Run as an ordinary
user. No PF, IP forwarding, aliases, DHCP, network extensions or changes to
the host's DNS settings are needed. A phone on Wi-Fi cannot reach this link.

## Run an offline trial

From the repository root on macOS with Go 1.26 and Python 3, run

```sh
go build -o localhost53 ./cmd/localhost53
python3 tests/integration/userspace.py ./localhost53 configs/macos-userspace.yaml
go test -race ./internal/netstack
go test -run '^$' -bench BenchmarkGuestTCP -benchtime=2s -count=3 ./internal/netstack
```

The script starts and stops the binary in a fresh directory, sends raw ARP
and DNS frames, checks a synthetic answer and exercises reconnect, status,
Web authentication, reload and cleanup. The Go suite runs a second IPv4
stack as the client and redirects outgoing connections to loopback test
services. The benchmark uploads 1 MiB per acknowledgement over one warm
connection, including both stacks and the Unix socket. It measures local
throughput and says nothing about a given WAN or VPN provider.

For a separate live trial, the following opt-in test uses system DNS and
sends an HTTPS HEAD request to example.com. The guest validates the certificate.

```sh
LOCALHOST53_TEST_HTTPS=1 go test -v -count=1 -run '^TestPublicHTTPS$' ./internal/netstack
```

If an existing proxy supplies synthetic addresses, read the tunnel section
below and also set `LOCALHOST53_TEST_UTUN` to the matching device for this test.

## Attach a guest

Use a short absolute state path within a private directory. The macOS Unix
socket path must fit in 103 bytes. Keep the state across restarts.

```sh
state="$PWD/guest-state"
./localhost53 plan --config configs/macos-userspace.yaml --state-dir "$state"
./localhost53 run --config configs/macos-userspace.yaml --state-dir "$state"
```

In another terminal in the same directory run

```sh
./localhost53 status --state-dir "$PWD/guest-state"
cat "$PWD/guest-state/web.token"
```

The token opens the console at http://127.0.0.1:8054. Treat both the token
and the socket as private. Anyone with access to the Ethernet socket can
act as the guest. Use only a trusted guest under your account. The fixed
MAC and IP checks limit mistakes, they do not authenticate an untrusted VM.

The peer connects to `guest-state/ethernet.sock` using a four-byte
big-endian length followed by a 14–1514 byte Ethernet frame. For a
[QEMU stream backend](https://www.qemu.org/docs/master/system/qemu-manpage.html)
the suggested device arguments are

```sh
-netdev stream,id=guest,server=off,addr.type=unix,addr.path="$PWD/guest-state/ethernet.sock" \
-device virtio-net-pci,netdev=guest,mac=52:54:00:12:34:56
```

Use a disposable guest with a single NIC. Only in the guest, configure
`10.53.0.2/24` with gateway and DNS `10.53.0.1`. There is no DHCP.
The [example](../configs/macos-userspace.yaml) selects example.com for
the virtual pool starting at `10.53.0.200`. Try resolving example.com
and fetching https://example.com/ from inside the guest. Automated tests
exercise the framing directly, without launching QEMU.

## What crosses the link

```text
guest ARP + DNS -> private Ethernet -> gVisor -> DNS policy + VIP journal
guest TCP / UDP -> private Ethernet -> gVisor -> traffic policy -> Mac socket
```

Like [Tailscale's userspace forwarding](https://tailscale.com/docs/reference/kernel-vs-userspace-routers),
this design terminates transport flows and creates outbound sockets.
[gVisor](https://gvisor.dev/docs/architecture_guide/networking/) runs
only in the process. The relay preserves TCP half-closes and UDP message
boundaries. TLS stays end to end. The remote endpoint sees the outbound
socket's source. There is no packet-level NAT, ICMP forwarding, inbound
port mapping, IPv6 or transparent access to a physical LAN.

* An exit named by a rule selects either `interface: system` for host routing
  or an existing interface via `IP_BOUND_IF`. A missing or unavailable named
  device fails closed. The console reports interface availability, which
  does not establish end-to-end reachability. A SOCKS or HTTP proxy alone
  does not provide a routable interface.
* DNS uses UDP and TCP port 53 **inside** the guest link. Reuse the
  [DNS policies](macos.md) including interface discovery, DoH and DoT
  upstreams. Explicit named DNS upstreams may use 127.0.0.1 on an unused
  high port. DNS discovery excludes local addresses. Guest-facing encrypted
  listeners are available in the separate resolver profile.
* The isolated socket accepts one /32 client on a private subnet. The relay rejects
  loopback, private, link-local, multicast, local host destinations and
  shared address space. Keep the guest trusted even with these filters.
  Host routes and third-party network software determine actual reachability.
* The relay admits up to 256 flows. Idle limits are five minutes for TCP
  and 30 seconds for UDP. Disconnecting ends the session. DNS leases survive
  in `userspace.json`. Active flows pin their VIP. Changing the pool, client,
  tunnel mode or exit layout with saved leases fails at startup. Let leases
  expire with the old profile running before such changes.
* Use SIGHUP or the console to reload DNS policy, rules, GeoIP or the default
  exit. The console cannot edit this profile. Stop with Ctrl-C. After an
  abnormal stop use `./localhost53 cleanup --state-dir "$PWD/guest-state"`
  to clear stale sockets while retaining lease history.

## Existing tunnels with synthetic DNS

Some host proxies answer with addresses from `198.18.0.0/15`. The default
profile rejects those relay targets. To use them, explicitly set top-level
`host_fake_ip: true`, use only the system DNS resolver, keep VIPs enabled,
and set the selected exit's interface to the proxy's current `utunN` device.
Check the device after each tunnel reconnect. Interface numbers may change.

Only VIPs with every applicable exit pinned to a utun device qualify. The
gateway checks the domain against the host resolver again for each new
synthetic flow. A changed mapping, missing device or failed bind prevents
the connection. Direct packets to the synthetic range are denied. To select
all such DNS answers, add a traffic rule matching `cidr: [198.18.0.0/15]`
and point it to the tunnel exit. No VPN or proxy software is installed or
configured by localhost53.
