# Native DNS on macOS

Use the native binary for DNS policy, encrypted resolution, caching and the
[local console](macos.png). It returns upstream addresses unchanged. The Mac
keeps its current DNS settings. Only clients that explicitly send queries
to this listener use the service.

For physical LAN clients using the existing Mac address, see
[single-IP SNI](address-modes.md#single-ip-on-macos-or-linux). For LAN or
routed addresses on macOS the experimental bridge requires an existing
Ethernet socket and a separate gateway address.
For a single local virtual client, see the [userspace gateway](userspace.md).
For kernel connection tracking, NAT and per-flow traffic
routing, run the Linux gateway on a separate host or in a bridged Linux VM.
Apple documents potential interference between application PF rules, macOS
services and other products in [TN3165](https://developer.apple.com/documentation/technotes/tn3165-packet-filter-is-not-api).
The native binary never loads PF rules, adds interface aliases, changes
sysctls, modifies routes or installs network extensions or background jobs.
It rejects Linux gateway configurations and refuses to run as root.

## Start without changing network settings

Build using Go 1.26 or newer on Apple silicon or Intel. Use a normal user
account. The example binds DNS to 127.0.0.1 on UDP and TCP port 1053 and the
console to 127.0.0.1 on port 8053. Neither is exposed to other devices.

```sh
go build -o localhost53 ./cmd/localhost53
./localhost53 validate --config configs/macos.yaml
./localhost53 plan --config configs/macos.yaml
./localhost53 run --config configs/macos.yaml
```

In a second terminal, inspect status and get the console token privately.

```sh
./localhost53 status
cat "$HOME/Library/Application Support/localhost53/web.token"
```

Open [the console](http://127.0.0.1:8053/) and use the policy tester for
an offline check. The example sends example.com and its subdomains to
Cloudflare via DoH, and other names to a discovered system DNS server.
Review [macos.yaml](../configs/macos.yaml) before sending real queries.
These optional commands send DNS requests to the configured servers.

```sh
dig @127.0.0.1 -p 1053 example.com A
dig +tcp @127.0.0.1 -p 1053 example.org A
```

Stop with Ctrl-C. A busy port causes startup to fail. Choose another port
in your copy of the configuration and leave the other service running.
Port 5353 is reserved for multicast DNS in this profile.

## DNS behavior

* Keep `mode: resolver`. Omit Linux fields including `gateway`, `egress`,
  top-level `rules`, `dns.enabled` and `dns.virtual_ip`. The Mac profile
  always runs DNS and has no forwarding backend. A Linux gateway also
  rejects a Mac profile.
* See [DNS policy](dns.md) for exact, suffix and client matches, explicit
  fallback, probes, TLS certificates and DNS transports. Named UDP, TCP,
  DoT, DoH and DoQ upstreams accept an optional `interface` instead of
  Linux `egress`. For example, `{name: office, type: udp, address:
  "10.20.0.53:53", interface: en0}` binds that resolver's sockets to en0
  using IP_BOUND_IF. A missing device fails that attempt. This leaves
  application traffic and the Mac's default route alone.
* `type: system` reads default IPv4 DNS server addresses from
  `/usr/sbin/scutil --dns`. `type: interface` with `interface: en0`
  reads the scoped servers for that interface and binds the DNS sockets
  to it. Discovery refreshes on demand after five seconds. No eligible
  server means failure unless you name a fallback. The output format can
  vary across macOS versions.
* Discovery uses plain DNS to those addresses. Supplemental domains,
  service-specific resolvers, mDNS, loopback stubs and local addresses are
  excluded. This does not reproduce macOS split DNS, search paths, VPN
  privacy policies or managed encryption. Configure explicit trusted
  upstreams and rules for private domains. Avoid forwarding loops.
* For an existing VPN, a reachable DNS server may be used over an existing
  tunnel interface when permitted. Interface numbers may change after
  reconnecting. A SOCKS proxy port cannot process DNS wire messages.
  The loopback profile accepts an explicitly configured DNS service on
  127.0.0.1 at a different high port, excluding the console and DNS ports.

## Optional LAN listener

Only configure LAN access on a trusted network. Use an existing private
IPv4 address on the chosen interface. Give only the intended clients
access. An example replacement for the `server` block follows.

```yaml
server:
  lan_interface: en0
  address: 192.168.50.2/24
  allowed_clients: [192.168.50.100/32]
```

Ordinary client DNS settings generally require `dns.port: 53`. If the
unprivileged process cannot bind it, use an available high port with
clients that support it. The daemon never elevates privileges, opens
firewall ports or changes client settings. Leave client default gateways
unchanged. The console remains on loopback. Restart if the assigned address
or device changes. LAN deployment requires your own firewall review.

## State and edits

The default state directory is `~/Library/Application Support/localhost53`.
To use a different location pass the same `--state-dir` to run, status and
cleanup. Choose an empty private directory (0700) with a short path for
the Unix socket. A directory lock prevents concurrent instances. The
directory retains a small ownership marker. Status reads a live snapshot
over a private Unix socket and works without the Web UI.

The example allows an authenticated reload and disables file editing.
SIGHUP re-reads the original YAML file. Only DNS policy changes apply
live. Enable `web.allow_edit` explicitly in a personal configuration copy
for the [editor](architecture.md#local-console). Saving replaces that file,
drops comments and leaves the previous version in `web.previous.yaml`.
Keep your configuration outside the state directory.

Normal exit removes the status socket and the current token. After a crash
`./localhost53 cleanup` can remove the stale socket while the service is
stopped. Restart rotates the token. No system network cleanup is needed.

## Offline verification

```sh
go vet ./...
go test -race ./...
go build -race -o localhost53 ./cmd/localhost53
python3 tests/integration/macos.py ./localhost53
```

The [macOS integration test](../tests/integration/macos.py) uses Python 3,
OpenSSL, a temporary certificate and two loopback DNS servers. It checks
real UDP, TCP, DoT and DoH requests, policy changes, login-protected APIs,
port collisions, duplicate starts, SNI listener admission, single-IP DNS
answers and cleanup. It makes no external DNS
queries and requires no administrator privileges.
