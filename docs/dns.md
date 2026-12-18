# Choosing DNS servers independently of traffic exits

For macOS use [the native profile](macos.md) for listener settings and
discovery. The selection rules and encrypted transports are shared.

On Linux start with [split-dns.yaml](../configs/split-dns.yaml). Replace the addresses,
interfaces and resolver operators with ones you trust. The example enables
the local editor. Remove the web block for a headless deployment.

The DNS policy answers “who resolves this question?” The top-level traffic
rules answer “which exit forwards the connection?” Either can be used alone.
For example, a private name can use your LAN resolver even when the resulting
connection goes through a routed tunnel.

## Selection

Replace `dns.upstream` with named resolvers. Keep all other DNS settings,
including the virtual pool if you need DNS-only steering.

```yaml
dns:
  enabled: true
  default_resolver: lan
  resolvers:
    - {name: lan, type: interface, interface: eth0}
    - name: secure
      type: doh
      url: https://cloudflare-dns.com/dns-query
      bootstrap: [1.1.1.1, 1.0.0.1]
      egress: secondary
    - {name: other, type: dot, address: "8.8.8.8:853", server_name: dns.google}
  rules:
    - match:
        domain: [a.example]
      resolver: secure
    - match:
        domain_suffix: [b.example]
        source: [192.168.50.100/32]
      resolver: other
```

Client 192.168.50.100 uses DoH through `secondary` for a.example, DoT via
host routing for b.example and its subdomains, and eth0's DNS otherwise.
Other clients also use DoH for a.example. Neither DNS rule alone creates
a virtual address.

Use 1–32 unique resolvers, a named default and up to 256 ordered rules.
The first match wins. Exact names and whole-label suffixes are alternatives.
If a source list is present, the client must also match one IPv4 prefix.
A source-only rule is valid. The initial decision also covers internal
CNAME follow-ups and address checks for HTTPS, SVCB and AAAA questions.

| Type | Required fields | Behavior |
| --- | --- | --- |
| `udp` | `address` | IPv4 and port, TCP retry on truncation |
| `tcp` | `address` | IPv4 and port, TCP only |
| `dot` | `address`, `server_name` | DNS over TLS with certificate verification |
| `doh` | `url`, `bootstrap` | HTTPS POST to a fixed path via 1–8 numeric IPv4 addresses |
| `doq` | `address`, `server_name` | [DNS over QUIC](https://www.rfc-editor.org/rfc/rfc9250), one connection per exchange |
| `system` | none | Plain IPv4 nameservers from resolv.conf |
| `interface` | `interface` | Plain IPv4 nameservers discovered for that Linux device |

Addresses include a port, e.g. `192.168.50.1:53`. TLS uses the system trust
store. DoH connects to a bootstrap IP, retaining the URL hostname for HTTP and
certificate verification. Redirects and environment proxies are ignored.
Use an HTTPS URL without credentials, query parameters or a fragment.
The resolver deducts HTTP Age from DNS TTLs per
[RFC 8484](https://www.rfc-editor.org/rfc/rfc8484#section-5.1).

## Discovery and routing

* `system` reads `/etc/resolv.conf`, trying
  `/run/systemd/resolve/resolv.conf` when no suitable numeric address is
  listed. Local stubs, host addresses and pool addresses are excluded.
* `interface` queries [systemd-resolved DNSEx](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.resolve1.html)
  by Linux interface index, then [NetworkManager NameserverData](https://networkmanager.dev/docs/api/latest/gdbus-org.freedesktop.NetworkManager.IP4Config.html)
  when resolved has no records for the link. It needs read access to the
  system bus. Servers marked with a TLS name or port 853 in DNSEx are skipped.
  Up to eight addresses are retained. Discovery refreshes on demand after
  five seconds. Missing services or usable servers cause selection failure.
* These modes read server addresses. They send plain DNS and do not inherit
  search suffixes, split DNS rules, DNSSEC validation or system encryption
  preferences. Configure named encrypted endpoints for private queries.
  Avoid upstreams that forward back to this machine.
* Without `egress`, queries use host routing, with device binding for
  `interface`. Set `egress` to force a configured device, source and policy
  mark. This overrides the discovery device for socket routing. The DNS
  destination must be reachable via that exit's routing table. For the
  on-link router itself, leave `egress` unset unless that table routes to it.

## Failure and observability

A resolver's optional `fallback` names another resolver. Cycles are rejected.
An unavailable route, discovery failure, transport failure, invalid reply,
REFUSED or SERVFAIL can advance to the next address or resolver. NXDOMAIN is
a final answer. A five-second question budget limits retries, so a long chain
may time out before reaching its last server. The traffic exit's fallback does
not change the DNS path. Choose fallbacks carefully because each may receive
the original question. An encrypted resolver never automatically falls back
to plaintext.

The console reports the last endpoint, latency, successes and failures.
Optional `probe: example.com` sends an uncached A lookup at startup and
on a 30-second timer without using fallback or allocating an address.
Choose a test name you are comfortable disclosing. Probe results are
diagnostic. Actual requests try their configured resolver first.

Cache entries are separated by selected resolver, serving endpoint,
routing parameters and DNS question. Reloading policy drops cached answers,
discovery results, transport pools and resolver counters. Existing virtual
leases and conntrack decisions keep their original traffic paths.

## Encrypted client access

Upstream encryption works with ordinary client DNS. To also offer encrypted
DNS to LAN clients, add this block inside `dns` and restart.

```yaml
  encrypted:
    dot_port: 853
    doh_port: 8443
    certificate: /etc/localhost53/fullchain.pem
    private_key: /etc/localhost53/privkey.pem
```

Provide a PEM certificate chain and matching private key readable by the
service. Clients must trust the issuer and use a matching server name.
Provision the gateway IP independently to avoid a bootstrap loop. Allow the
chosen TCP ports only from approved devices. Both listeners use the configured
LAN address, device, allowed clients and shared DNS policy. DoH accepts GET
and POST over HTTP/1.1 or HTTP/2 at `/dns-query`. Omit either port to disable it. Plain DNS remains
available on port 53. DoQ is upstream only. Manage renewal externally and
restart to load renewed keys. The Web UI has its own local listener.
