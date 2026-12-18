# Design and milestones

1. Validate one strict YAML document and build an isolated LAN testbed.
2. Reserve on-link /32 aliases, test ARP and establish marked return paths.
3. Forward DNS and persist expiring bindings before advertising them.
4. Compile ordered policy for DNS and packet classification.
5. Route gateway traffic using conntrack marks and dedicated IPv4 tables.
6. Reconcile link state, pin live flows, reload policy and recover owned resources.
7. Verify both architectures, run namespace regressions and document operations.

The daemon owns a single IPv4 nftables table per network namespace.
Netlink manages aliases, private policy routes and rules. The kernel forwards
every packet. No client daemon, DHCP service or tunnel management is involved.
