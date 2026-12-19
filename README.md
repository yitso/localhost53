# localhost53

[![Linux checks](https://github.com/yitso/localhost53/actions/workflows/linux.yml/badge.svg)](https://github.com/yitso/localhost53/actions/workflows/linux.yml)

[![macOS checks](https://github.com/yitso/localhost53/actions/workflows/macos.yml/badge.svg)](https://github.com/yitso/localhost53/actions/workflows/macos.yml)

A self-hosted DNS resolver for macOS and Linux, with a programmable IPv4
gateway on Linux amd64 and arm64. Keep your router, DHCP and Wi-Fi.

## Choose a connection mode

| Mode | Client changes | Address returned for a selected name |
| --- | --- | --- |
| [Single IP / SNI](configs/sni.yaml) | DNS | Existing host IP. TCP TLS with visible SNI and optional HTTP. No address pool. |
| [LAN](configs/example.yaml) | DNS | An explicitly reserved, directly reachable IPv4 address. |
| [Routed](configs/routed.yaml) | DNS and gateway | A separate private range reached via localhost53. No LAN aliases for the pool. |

Read the [mode guide](docs/address-modes.md) before deployment. The sample
addresses do not establish ownership. The pool must have an explicit mode
and bounds. LAN use requires reservation outside DHCP, a matching startup
confirmation and successful conflict checks. If the pool overlaps an existing
host or VPN, choose another range. Declare hidden ranges in `excluded_networks`.

## Native macOS DNS

Run as an ordinary user with Go 1.26 or newer. The [Mac profile](configs/macos.yaml)
listens on 127.0.0.1 port 1053, serves a token-protected [local console](docs/macos.png)
and leaves system DNS, interfaces, routing and firewall settings alone.

```sh
go build -o localhost53 ./cmd/localhost53
./localhost53 run --config configs/macos.yaml
```

See the [macOS guide](docs/macos.md) for local testing, private LAN access,
per-interface DNS and encrypted upstreams. The resolver profile returns real
addresses.

## Experimental macOS userspace gateway

One trusted local virtual Ethernet peer can use a [separate profile](configs/macos-userspace.yaml)
for DNS, virtual IPs and IPv4 TCP/UDP forwarding through existing Mac sockets.
Try the [offline demo and tests](docs/userspace.md) without sudo. The virtual
addresses exist only inside the process. For physical devices use the
single-IP profile or evaluate the [external Ethernet bridge](docs/address-modes.md#experimental-macos-bridge-for-physical-clients)
on a separately reserved gateway address. The bridge requires an existing
trusted helper and explicit IP/MAC bindings.

## Linux gateway

Choose
an exit by name or address using interfaces that Linux already knows how to
route through. No client installation is needed.

| Client settings | What happens |
| --- | --- |
| DNS = 192.168.50.2, gateway = 192.168.50.1 | Ordinary A records stay real. For selected answers, the client connects to a reserved on-link IPv4 address. Linux translates and routes the connection. |
| DNS and gateway = 192.168.50.2 | The same virtual addresses work. Other off-LAN IPv4 packets use ordered rules and a default exit, including direct IP and encrypted tunnel outer packets. |

The two client types can coexist on one LAN. For a gateway without virtual
addresses, disable the pool and remove its mode and bounds. Set `dns.enabled: false`
for IP-only routing and remove domain rules. See the [example](configs/example.yaml)
and the [architecture and policy reference](docs/architecture.md).

Choose DNS servers separately from traffic exits. For instance, use the LAN
adapter's nameserver by default, DoH for a.example and DoT for b.example.
The [split DNS example](configs/split-dns.yaml) and [DNS guide](docs/dns.md)
cover system and interface discovery, UDP, TCP, DoT, DoH, DoQ, explicit DNS
egress, fallback and optional encrypted LAN listeners.

## Try it in isolation first

Use Go 1.26 or newer, Linux with nftables, IPv4 NAT, conntrack netlink and
policy routing. An ARM64 Linux VM needs a bridged adapter reachable by the
clients. A private NAT-only VM adapter usually cannot answer LAN ARP.

```sh
go build -o localhost53 ./cmd/localhost53
go vet ./...
go test -race ./...
./localhost53 validate --config configs/example.yaml
./localhost53 plan --config configs/example.yaml
```

The [integration test](tests/integration/run.sh) needs a disposable Linux
machine with root, iproute2, nftables, dig, HTTP/2-enabled curl, sysctl, OpenSSL, Bash and
Python 3. Install dbus-daemon for the private-bus discovery test in go test.
Run `sudo bash tests/integration/run.sh` from the repository root after building.
It uses new network namespaces, veth pairs and offline endpoints. It never
changes the host's interfaces, routes or forwarding sysctls.

## Choosing a deployment

For full forwarding on a Mac mini, run Linux arm64 in a dedicated VM with a
bridged LAN adapter. Verify client ARP reachability before deploying. The
kernel data plane requires Linux. A standard [Docker bridge](https://docs.docker.com/engine/network/drivers/bridge/)
puts containers on a separate network. Publishing port 53 alone leaves
clients unable to reach the virtual addresses. Avoid privileged containers
sharing host networking. A dedicated VM keeps routing changes inside the guest.

An external VPN or Shadowsocks client can supply a usable exit if Linux sees
a routed interface or a reachable next hop that accepts forwarded IPv4 traffic.
A SOCKS or HTTP proxy port alone cannot serve as an exit. A Mac host tunnel
is not automatically available in a bridged VM. Configure the tunnel externally
in Linux or provide a separately managed gateway. Check UDP support, policy
marks, return routes and the provider's forwarding policy.

## Deploy the Linux gateway

1. Give the Linux host a stable LAN address. For LAN mode, reserve every
   virtual address outside DHCP and other static assignments. Confirm ARP works between clients
   and host. The daemon probes for conflicts before adding the /32 aliases.
   Sleeping hosts, packet loss and wireless isolation can hide conflicts.
   Without a reserved pool, DNS-only steering is unsafe and startup is rejected.
2. Copy the example to `config.yaml`. Check each next hop, source and interface.
   Use an unused routing table per exit. Reserve the mark byte in **both**
   packet and conntrack marks. Check `ip -4 rule`, `ip -4 route show table all`
   and `nft list ruleset`, including marks used by other software. Use a
   dedicated LAN ingress for gateway mode. The daemon drops unclassified
   forwarded packets arriving there and never overrides another firewall's drop.
3. Prepare host networking deliberately. Enable IPv4 forwarding only on a
   suitably firewalled host. Require `net.ipv4.ip_forward=1` and
   `net.ipv4.conf.{all,LAN}.send_redirects=0` (both entries).
   Use loose reverse-path filtering (2) on each exit if routing is asymmetric.
   Strict effective rp_filter makes an exit unavailable. The daemon writes no
   sysctls. After DNAT the kernel forwards packets between the client and
   the real destination. Redirects could teach clients to skip this hop.
   Changing ip_forward can reset IPv4 parameters, so set it first and review
   the [kernel settings](https://docs.kernel.org/networking/ip-sysctl.html)
   before enabling service. Keep a baseline firewall blocking unsolicited WAN forwarding and
   unauthorized LAN transit even while the service is stopped. Permit the
   intended forwarded traffic and established replies, plus TCP/UDP 53 from
   approved clients. Keep the LAN trusted. Source CIDRs do not authenticate devices.
4. Run with CAP_NET_ADMIN for netlink, nftables and socket marks,
   CAP_NET_RAW for ARP and device binding, and CAP_NET_BIND_SERVICE for DNS
   where port 53 is privileged. Provide a persistent, private, service-owned
   directory at `/var/lib/localhost53` (0700). Root in an isolated VM is useful
   for initial testing. Keep port 53 free at the configured address.

```sh
# Only for LAN pools. Set RESERVED to the already reserved START-END pair.
sudo ./localhost53 run --config config.yaml --confirm-reserved "${RESERVED:?reserve the pool first}"
# For routed or gateway-only configurations omit --confirm-reserved.
# In another shell
sudo ./localhost53 status
# Send SIGHUP to reload policy. SIGINT or SIGTERM stops and cleans up.
# After a crash, restart with the same config and state, or run
sudo ./localhost53 cleanup
```

`validate` and `plan` are offline. Runtime checks include actual LAN address,
ownership and ARP conflicts. `status` prints the last journal snapshot including
rules, health and bindings. `--state-dir /absolute/path` overrides the state
directory for each command. Keep it unchanged across restarts. Cleanup leaves
leases on disk to protect clients with cached answers. Treat that file as
private DNS history. Never copy active state between hosts.

## Optional Web UI

The [Chinese-language console](docs/web-ui.png) is embedded in the binary.
The screenshot uses simulated traffic. No frontend build, CDN or separate
service is required. The listener is disabled by default. Add this top-level
section to your YAML and restart the daemon to enable it.

```yaml
web:
  listen: 127.0.0.1:8053
  allow_reload: false
  allow_edit: false
```

Open [the local console](http://127.0.0.1:8053/) on the Linux host. Read
the login token with `sudo cat /var/lib/localhost53/web.token` in a private
terminal. With a custom state directory, read `web.token` there instead.
Every start rotates the token. The browser keeps it in memory until logout
or a page reload. Treat it as sensitive. The console shows client addresses,
domain associations and network configuration.

For a Linux VM, forward the port over SSH from your Mac. Replace the user
and VM address below, keep the SSH session open, then open the same local URL.

```sh
ssh -N -L 127.0.0.1:8053:127.0.0.1:8053 user@192.168.50.2
```

The UI polls every five seconds. It displays DNS request and failure counts,
cache hit rate, exit health, fallback decisions, mappings and active policy.
The rule tester checks a hypothetical client, domain, real IP and transport
against the loaded rules. It performs no network I/O and does not predict
existing conntrack or lease decisions. Configuration stays in YAML.
Set `allow_reload: true` explicitly to enable the confirmation button on
the policy page. Reload uses the same validation and limits as SIGHUP.

Set `allow_edit: true` separately to enable the [visual editor](docs/dns-editor.png)
and its configuration API. This grants the token holder administrator access
to DNS and traffic policy. Keep the token private. The editor validates a
draft and previews YAML before applying changes. Online saves reformat YAML,
remove comments and keep the last original in `web.previous.yaml` under the
state directory. Changes needing a restart are download-only. See the
[save and recovery details](docs/architecture.md#local-console).

## Limits

* DNS-only steering misses hardcoded IPs, independent encrypted DNS, old
  cached results and traffic that never reaches this host. Avoid secondary
  resolvers on participating clients. DNS caches that ignore TTLs can outlive
  the configured grace period.
* Gateway mode cannot control traffic bypassing this gateway, native IPv6,
  encrypted VPN contents or enterprise security policies. Local peers still
  communicate directly. There is no TLS interception, VPN service, DHCP,
  router configuration, subscription download or interface provisioning.
* LAN pools need working ARP and compatible LAN isolation. Routed pools
  need clients to use the gateway. Budget one address per distinct name, real IP and
  forwarding decision, including draining answers. A CDN can use many slots.
  Failed publication, exhaustion and unavailable strict exits return SERVFAIL.
* Selected AAAA, HTTPS and SVCB queries receive an empty successful answer.
  Rewrites clear AD and strip signatures. Validating clients may reject
  synthetic data. The daemon does not validate DNSSEC itself. Plain DNS to
  numeric upstream addresses requires a trusted path.
* Use a small home network. Rule publication rebuilds a private nftables
  table atomically. Very large policies, GeoIP datasets or binding counts may
  exceed the kernel's netlink transaction limits. Test your exact configuration.

[MIT license](LICENSE).
