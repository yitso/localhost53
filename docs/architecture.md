# Architecture and configuration

See [address modes and safety checks](address-modes.md) for single-IP SNI
relaying on macOS and Linux, LAN reservations and routed pools.

The [native macOS profile](macos.md) shares the resolver, DNS rules,
encrypted listeners and Web console. It has a separate configuration
decoder and returns responses before the address mapping stage. The
[experimental macOS gateway](userspace.md) runs the same policy and lease
manager against a private gVisor Ethernet endpoint. The kernel forwarding
architecture below runs on Linux.

## Packet paths

```text
                         selected DNS upstream
                                  ^
                                  |
client -- plain or TLS -> resolver + ordered policy --> lease journal
   |                                                     |
   | ARP for on-link /32                         nftables transaction
   v                                                     |
LAN --> conntrack --> classify --> DNAT --> ip rule --> forward --> SNAT
                       -151        -101       |           10         99
                                              v
                                      per-exit IPv4 table
```

The Go process handles DNS and programs Linux. No application data flows
through Go. The existing router continues serving DHCP and routing ordinary
clients. An on-link virtual address belongs to the Linux LAN interface and
responds to ARP without a static route on the router. A routed virtual
address is matched in prerouting without an alias. A forward hook at
priority 9 drops any original packet still addressed to the routed pool.

Only original-direction packets on the LAN from allowed IPv4 prefixes enter
classification. Conntrack attaches at -200. At -151 a known connection
restores its exit byte into the packet mark, preserving other bits. New flows
use their virtual binding or the first matching real-address rule. The -101
destination NAT hook translates virtual addresses. Marked policy rules then
select a private table with a preferred unicast default and a higher-metric
unreachable default. The latter blocks fall-through on route loss.

The forward hook checks the actual output interface. An accept verdict still
allows other base chains to enforce their own policy. Masquerade or explicit
SNAT forces replies through the Linux host even when both sides use the same
Ethernet interface. Reverse NAT restores the client-facing tuple. Reply
packets skip exit selection and use the normal LAN route. Host-originated
DNS queries use host routing unless the chosen resolver binds the socket
to a device or to a specific exit's device, source and packet mark.

## Configuration reference

Start with [example.yaml](../configs/example.yaml). Use a single YAML document
under 1 MiB. Unknown fields, aliases, merge keys, nulls, invalid references,
non-canonical CIDRs and cycles are rejected. Configuration and GeoIP files
must be trusted local files.

### Server

* `lan_interface` names an existing LAN device. `address` includes the host
  address and prefix, e.g. `192.168.50.2/24`. IPv4 prefixes shorter than /8
  are rejected. `allowed_clients` is a nonempty list of up to 64 canonical
  subnets within that LAN. Use /32 for individual clients.
* `mark_shift` (default 16, range 0–24) reserves eight bits starting at that
  bit. The mask is `255 << mark_shift` and the value is `id << mark_shift`.
  `rule_priority` (default 10530, range 1–32000) is added to each exit ID.
  Place these rules before any existing policy that could capture the same
  traffic. The local-address rule should remain first. Inspect third-party
  rules and mark usage manually. Conflict checks cannot infer all policies.

### Local console

Omit `web` to disable it. The only accepted listener is `127.0.0.1` with
port 1024–65535. A private mode-0600 token file under the locked state
directory authenticates requests. The console serves its static assets
locally, rejects foreign Host and Origin values and sends no-store responses.
The status endpoint projects the current in-memory generation without the
ownership token or GeoIP database. It includes sensitive live bindings.
The optional reload action is serialized with the netlink event loop.
The `allow_reload` and `allow_edit` switches default to false. The former
permits re-reading the deployment file. The latter allows editing and
applying policies even if manual reload is disabled.

With editing enabled, use a regular YAML file in a trusted directory
where the service may create and rename files. The editor loads the disk
version, checks a SHA-256 revision on preview and save, and rejects stale
drafts. Keep a single writer. The service stages a private backup at
`web.previous.yaml`, replaces the configuration by rename and applies
the update in the main event loop. If applying fails it attempts to restore
the original unless another writer changed the file. Inspect the backup
and live file after a crash or rollback error. Saving preserves Unix owner
and mode, reorders and reformats YAML, and drops comments. Manage custom
ACLs and security labels externally. Keep backups of your own.

The Web listener and permissions, GeoIP file path and TLS paths stay under
operator control. Drafts that need a restart can be validated and downloaded.
They cannot be saved by the daemon. Treat downloaded files as private.

With the console enabled, a 720-slot ring holds five-second counts over
one hour. The UI aggregates these into 5, 15 or 60 second intervals.
Totals reset on process start. Queries count admitted-format requests from
allowed clients. Failures count SERVFAIL responses including capacity errors.
The cache rate is hits divided by cache lookups. A CNAME or hint check may
require more than one lookup. No extra query names are retained for charts.
See [access and SSH instructions](../README.md#optional-web-ui).

### DNS

* `enabled` turns on UDP and TCP port 53 bound to the LAN address and device.
  Use either `upstream` with 1–8 numeric IPv4 endpoints with ports or
  named resolvers and a default. See [DNS selection and encryption](dns.md)
  for ordered DNS rules, discovery and additional listeners. Self addresses
  and pool addresses are rejected. Do not configure upstreams that delegate
  back to localhost53. A request has a five-second upstream budget, with
  TCP retry for truncated UDP replies. EDNS size is bounded at 1232. The
  DO flag is forwarded. Client EDNS options such as ECS are not relayed.
* `concurrency` defaults to 64 (1–512). `cache_size` defaults to 1024
  positive responses (0–16384). Zero disables caching. The upstream cache
  ages TTLs, caps retention at one hour and never holds synthesized records.
  Each request gets its own ID and advertised UDP size. Oversized UDP
  responses use TC. TCP clients can request complete answers.
* `virtual_ip.enabled` requires `mode: lan` or `mode: routed` and inclusive
  `pool_start` and `pool_end`, at most 256 addresses. LAN interface names for aliases are
  limited to 12 bytes. `ttl` caps advertised seconds at 60 by default
  (1–3600). `grace` retains leases for 300 extra seconds (30–86400).
  Configure this for the slowest caches on the LAN. Do not put the router,
  server, DHCP ranges, static hosts or other reservations in this pool.
* The resolver follows up to 16 names and handles up to 64 A records together.
  It excludes local and LAN targets from virtual forwarding. Address selection
  considers the original name and CNAME chain. Selected AAAA, HTTPS, SVCB
  and ANY replies are suppressed, including hints. Direct responses keep
  their upstream semantics where possible. A mixed A answer can contain both
  real and virtual addresses. DNSSEC signature validation is incompatible
  with rewritten records. Failure to classify hints fails closed.

### Exits and gateway

`egress` contains 1–32 entries. Each needs a unique lowercase `name`, an
existing `interface`, a unique integer `id` (1–255) and an unused `table`
(256–2147483647). An interface may serve multiple exits with different next
hops. `gateway.enabled` enables real-address forwarding and requires a
`default_egress`. Omit that field when gateway forwarding is disabled.

* Set `gateway` to an IPv4 next hop reachable on that interface. If omitted,
  the lowest metric IPv4 default for the device in the main table supplies
  the next hop. For a routed point-to-point tunnel with no next hop, use
  `direct: true` instead. The tunnel must already route the requested
  destinations. For example, WireGuard AllowedIPs remain the operator's
  responsibility. Direct mode is disallowed on the LAN interface.
* Optional `source` pins a local IPv4 address and enables explicit SNAT.
  Otherwise an assigned IPv4 source and masquerade are used. Missing links,
  sources, routes and strict reverse-path filtering make the exit unavailable.
  Link, address and route netlink notifications are coalesced at one second.
  A periodic check also runs after five seconds without events.
* Optional `probe: 198.51.100.10:443` makes a one-second TCP connect attempt
  using the chosen source, SO_BINDTODEVICE and SO_MARK. Choose a reachable
  endpoint that you control. Without a probe, local route and link health
  cannot detect an upstream outage.
* Optional `fallback: home` allows new flows to use another healthy exit.
  Without it a failed exit drops packets. Established connections keep their
  marked exit or fail. They do not migrate to the fallback. A lost conntrack
  entry, link change or NAT address removal can break a live connection.

### Rules

The first matching rule wins. Each rule names `egress` and a `match` map.
Up to 256 rules are supported. Lists are alternatives, and different condition
groups must all match. A final `match: {}` selects all destinations, including
DNS answers. For a gateway-only default prefer `gateway.default_egress`.

| Match field | Value |
| --- | --- |
| `domain`, `domain_suffix` | Alternative names, case-insensitive with optional trailing dot. Suffixes include the apex and whole labels only. |
| `source`, `cidr` | Lists of IPv4 client and real destination CIDRs respectively |
| `protocol` | tcp, udp, icmp or an IP protocol number from 1 to 255 |
| `ports` | Destination ports 1–65535, requires TCP or UDP |
| `geoip` | Two-letter uppercase codes present in the local prefix file |

Set top-level `geo_file` to an absolute path or a path relative to the working
directory. Supply one IPv4 network and code per line, for example
`203.0.113.0/24 XX`. Blank lines and lines beginning with # are ignored.
Use a compact, disjoint, prefiltered prefix list. There is no downloader.

DNS knows the client, name and real address, but cannot know a future port.
A pure transport condition alone does not select a virtual address. When a
name or destination selects one, matching transport conditions remain in
order for packet-time evaluation. Unmatched transports on that virtual
address are dropped. Use an explicit final choice for that name if needed.

With virtual addresses, direct IP connections use IP rules. Without them,
gateway DNS observations associate a client and real IP for at most the A TTL
and one hour, up to 1024 associations. Conflicting names make an association
ambiguous and disable name matching. Independent DNS, IP literals and VPN
packets without associations use only observable fields. Tunnel contents are
never inspected.

## Publication, reload and recovery

A single state directory is locked per instance. A random owner token is stored
in a private JSON journal and an identifying chain in `table ip localhost53`.
Each /32 carries a LAN alias label. Private defaults use a token-derived
metric. Routes and policy rules use protocol 241. Existing foreign resources
in required slots block startup. Reserve these identifiers for the entire
lifetime of an installation. Do not add third-party rules to the owned table.

After static and host checks, three rounds of ARP probes check the LAN
pool, including held addresses during crash recovery. The ongoing ARP
monitor stops the daemon on conflicts. Routed addresses skip ARP.
A closed classifier is installed before aliases and routes. The controller
saves leases using fsync, rename and directory sync before publishing the
complete ruleset in one nftables transaction. It answers only after kernel
acknowledgment. A failed update preserves the previous ruleset. Route and
address changes are separate netlink operations protected by the closed
classifier, unreachable routes and output checks.

A lease key includes original name, real address and ordered choices.
Clients sharing a decision can share an address, but each must query DNS
itself. New admission stops after TTL plus grace. Another 30 seconds later
the allocator checks conntrack original destinations. Busy leases and leases
whose activity cannot be determined stay reserved. Keep the clock accurate,
the journal intact and the same namespace and state directory after a crash.

SIGHUP re-reads the original file, including GeoIP data. DNS resolver
definitions and selection rules, traffic rules, GeoIP and the gateway
default can change live. Listeners, cache limits and concurrency need a
restart. Existing leases retain their
decisions and new answers can allocate different addresses. To change the
pool, LAN or exits, stop client queries, let leases drain while the service
is running, then stop gracefully. A crash can leave active kernel rules.
Restart with matching resources or use cleanup in the same namespace.
SIGTERM, SIGINT and cleanup withdraw the owned resources without flushing
global state, deleting conntrack entries or changing system sysctls.

## Implementation milestones

The Linux testbed covers reserved addresses and ARP, kernel NAT and routing,
DNS, policy and connection pinning, then recovery and failure handling.
The [namespace script](../tests/integration/run.sh) shows the exact topology
and checks. The local endpoints in both exit namespaces use the same IPv4
address. Their observed source addresses distinguish the actual paths.
The DNS fixtures share a destination address but give different answers.
The suite edits policy over loopback, checks that stale saves fail, tests
both LAN TLS listeners and disables an exit to verify strict DNS failure
and explicit fallback.
