# Choosing the address a client connects to

In all three modes the **DNS server** is a stable address. The answer to a
selected A query determines where the **next connection** goes. Use one
profile per installation. Start with `validate` and `plan`. Both are offline.
A successful plan cannot establish that an address is free.

| Profile | Selected DNS answer | What the client changes | Traffic covered |
| --- | --- | --- | --- |
| [Single IP](../configs/sni.yaml) | Existing host IP | DNS | TCP TLS with visible SNI, optional HTTP |
| [LAN](../configs/example.yaml) | A reserved address in the client subnet | DNS | IPv4 connections to the reserved IP |
| [Routed](../configs/routed.yaml) | An address in a separate private range | DNS and IPv4 gateway | IPv4 connections reaching the gateway |

The Linux gateway can also apply IP rules when clients send other packets
through it. The macOS userspace gateway handles TCP and UDP to public IPv4
destinations. Its [isolated LAN](../configs/macos-userspace.yaml) and
[isolated routed](../configs/macos-routed.yaml) examples only serve a virtual
peer. For physical devices see the bridge section below.

## Single IP on macOS or Linux

Use this when the host already has a stable LAN IP and you cannot reserve
additional addresses. Set `mode: sni`, the actual LAN interface and address,
the allowed clients, listeners, DNS policy, exits and domain rules. For
example, if the host owns `192.168.50.2`, a selected A answer for example.com
can be `192.168.50.2`. The browser still opens https://example.com and
checks that site's certificate. The service reads the TLS ClientHello and
relays the original bytes to a previously resolved address on TCP 443. It
has no site key. Optional plaintext HTTP uses the Host header on each
request and connects to port 80. CONNECT and protocol upgrades are refused.

* Leave the router as default gateway. Use a direct DNS connection to
  localhost53. An intermediary DNS cache may hide the client's address.
  Use ports 53, 443 and optionally 80 for normal clients. Use a distinct
  port such as 8443 for the DNS-over-HTTPS listener. A busy port stops
  startup. The service never evicts another listener.
* Only an explicit domain rule, optionally limited by source, and a recent
  A query from the same IP authorize a connection. The first safe A result
  is used. Grants last at most 60 seconds plus five seconds of grace.
  The table holds 4096 grants. Restart or policy reload clears it. Cached
  answers may require a fresh DNS query. Limit access to trusted devices.
  A visible name cannot authenticate the contents of an encrypted stream.
* Selected AAAA, HTTPS and SVCB queries get empty answers. ECH that hides
  the intended name, absent SNI, QUIC, UDP and arbitrary TCP protocols
  cannot use this method. No speculative forwarding to an unknown name.
  An application may retry over TCP. Rewrites can break DNSSEC validation.
  Check other services on the shared IP. A connection to another port may
  reach an unrelated host listener. Only use this profile for known web clients.
* Use `interface: system` to follow host routing or specify an existing
  device. DNS routing is configured separately. System DNS must not loop
  back to this service. Never point the host's own resolver at this profile.
  On Linux low ports may require CAP_NET_BIND_SERVICE and interface binding
  may require CAP_NET_RAW. Use a separate private state directory from the
  Linux kernel gateway. On macOS run as a normal user.

## LAN and routed pools

Set `dns.virtual_ip.enabled: true`, `mode: lan` or `mode: routed` under
`dns.virtual_ip`, and explicitly set `pool_start` and `pool_end`. Bounds
are inclusive, limited to 256 addresses. Older LAN configurations must add
`mode: lan`. The service does not pick addresses by scanning the LAN.

**LAN** requires a reachable shared subnet. Before starting, check the
router's DHCP scope, leases, reservations, static devices and other
network software. Exclude the whole pool from DHCP and reserve it solely
for localhost53. No router registration or static route is needed for
on-link delivery. If a printer owns `192.168.50.240`, leave it alone and
choose another range. If ownership is unclear, use single IP.

Linux requires `--confirm-reserved START-END` matching the actual pool
on every `run`. It checks host addresses, next hops and routes and sends
three rounds of ARP probes before attaching /32 aliases. A conflict aborts
the entire pool. The ARP monitor remains active. A late conflict triggers
shutdown and withdrawal of owned aliases. See [RFC 5227](https://www.rfc-editor.org/rfc/rfc5227.html)
for the limitations of address conflict detection. Sleeping hosts, isolation,
filtered broadcasts and devices on another VLAN can hide conflicts. Probes
cannot replace a reservation.

**Routed** requires `gateway.enabled: true` and a separate private IPv4
range outside the LAN. Choose a range unused by the host, clients, VPNs,
containers and any reachable networks. Clients send packets to the gateway's
MAC. There are no pool aliases, ARP replies for the pool or changes to the
main router. A client using the original router without a route through
localhost53 cannot use these answers. Unallocated addresses are dropped.

## Existing VPN and Fake-IP software

The pool cannot intersect `198.18.0.0/15`. Add other synthetic pools and
reserved networks as top-level `excluded_networks` in a pool profile.
A single occupied address can be listed as a /32. An overlap rejects the
configuration. This list does not install firewall rules.

```yaml
excluded_networks:
  - 198.18.0.0/15
  - 10.77.0.0/16
  - 192.168.50.240/32
```

Startup and periodic checks read host addresses and IPv4 routes. Defaults
do not imply ownership of every destination. The isolated Mac test peer
allows an aggregate private block routed via the physical default gateway.
Specific routes still block overlapping pools. No host route check can find
a pool used only inside an application or another machine. Declare it
explicitly. If a VPN owns the range, select a different range or mode.

Single IP and virtual pool profiles refuse to pass raw A answers in the
benchmark block to clients. Prefer a DNS resolver returning real addresses.
The optional [Mac host proxy setting](userspace.md) also works for SNI.
It requires explicit `host_fake_ip: true`, a system resolver and an explicitly
selected utun exit for each synthetic destination. The name is rechecked
before connecting. Keep this disabled when using ordinary DNS.

## Experimental macOS bridge for physical clients

[Bridge example](../configs/macos-bridge.yaml). The Mac keeps its own
address. The in-process gateway needs a **separate reserved LAN address**
and a unique locally administered unicast MAC. The gateway address must
differ from the Mac, the router, the clients and the pool. For routed mode
replace the LAN pool with a routed one and keep the gateway address reserved.

1. Provide an existing trusted bridged Ethernet Unix stream socket on
   the specified interface using QEMU socket framing, a four-byte
   big-endian length followed by one Ethernet frame. The socket must be
   owned by the current user or root, with no world-write permission.
   Protect its parent directory. localhost53 does not install, configure
   or launch the bridge. A helper must support the separate MAC and ARP.
   An ordinary Wi-Fi adapter or NAT socket may be unsuitable.
2. Supply the actual `bridge.interface`, `socket`, `mac` and `witness`.
   Choose a known reachable peer such as the router as witness. Set one
   `allowed_clients` /32 per device and the corresponding IP-to-MAC entries
   in `bridge.clients`. Use stable addresses and account for private Wi-Fi
   MAC rotation. The helper must be on the correct LAN. A socket path
   cannot establish this by itself.
3. Check `plan`. Run with `--confirm-reserved GATEWAY,START-END` for LAN
   or `--confirm-reserved GATEWAY` for routed. Without `bridge`, the
   user-space endpoint stays isolated on its own Unix socket.
4. The gateway checks the host subnet and routes, probes the witness and
   every claimed address, and waits for a witness reply. A missing reply
   or an observed conflict stops startup. Check the connected status
   before configuring one test client. Conflicting ARP or IPv4 sources
   stop the bridge even when the sender is outside the client list.

No mode installs PF rules, sets macOS addresses, modifies routes, changes
DNS, enables IP forwarding or reconfigures a VPN on the Mac. An external
bridge is independently administered. Its behavior and the LAN's handling
of multiple MAC addresses require separate physical verification.

## Changing modes

The Web console shows the active mode. The Linux configuration editor can
prepare LAN or routed YAML. Choose single IP with its own YAML profile.
Topology changes require a restart. First stop advertising the old addresses,
allow cached records and leases to drain, stop the daemon and clean up its
owned state. Retain the journal across ordinary restarts. Never bypass
outstanding lease checks by deleting state or reassigning a range early.
