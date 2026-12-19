#!/usr/bin/env bash
# Run from repo root on a disposable Linux runner with root privileges.
set -euo pipefail
test "$(id -u)" = 0
for t in ip nft dig curl python3 openssl; do command -v "$t"; done
dir=$(mktemp -d)
prefix="l53-$$"
ns() { ip netns exec "$prefix-$1" "${@:2}"; }
finish() {
  set +e
  if [[ $1 != 0 ]]; then
    cat "$dir/log"
    ns gw nft list ruleset
    ns gw ip rule
    ns gw ip route show table all
  fi
  for n in gw client other lan router alt; do
    ip netns pids "$prefix-$n" | xargs -r kill -KILL
    ip netns del "$prefix-$n"
  done
  rm -rf -- "$dir"
}
trap 'echo "failed at line $LINENO" >&2' ERR
trap 'finish $?' EXIT
for n in lan gw client other router alt; do
  ip netns add "$prefix-$n"
  ns "$n" ip link set lo up
done
pair() {
  ns "$1" ip link add "$2" type veth peer name "$4" netns "$prefix-$3"
  ns "$1" ip link set "$2" up
  ns "$3" ip link set "$4" up
}
ns lan ip link add br0 type bridge
ns lan ip link set br0 up
for n in client other gw router; do
  pair lan "$n" "$n" eth0
  ns lan ip link set "$n" master br0
done
pair gw eth1 alt wan0
ns gw ip addr add 192.168.50.2/24 dev eth0
ns gw ip addr add 172.20.0.2/24 dev eth1
ns router ip addr add 192.168.50.1/24 dev eth0
ns alt ip addr add 172.20.0.1/24 dev wan0
ns client ip addr add 192.168.50.100/24 dev eth0
ns other ip addr add 192.168.50.101/24 dev eth0
for n in client other gw; do ns "$n" ip route add default via 192.168.50.1; done
for n in alt router; do
  ns "$n" ip addr add 198.51.100.10/32 dev lo
  ip netns exec "$prefix-$n" python3 tests/integration/endpoint.py "$n" &
done
ns gw sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.send_redirects=0 net.ipv4.conf.eth0.send_redirects=0
for n in all eth0 eth1; do ns gw sysctl -qw "net.ipv4.conf.$n.rp_filter=2"; done
ns gw nft add table ip unrelated
ns gw ip rule add priority 11234 fwmark 77 table 555
ns gw ip addr add 192.168.50.220/32 dev eth0
openssl req -newkey rsa:2048 -nodes -x509 -days 1 -subj /CN=gateway.test -addext subjectAltName=IP:192.168.50.2 -keyout "$dir/key" -out "$dir/cert" 2>/dev/null
cat > "$dir/cfg" <<YAML
web: {listen: 127.0.0.1:8053, allow_reload: true, allow_edit: true}
server:
  lan_interface: eth0
  address: 192.168.50.2/24
  allowed_clients: [192.168.50.100/32]
dns:
  enabled: true
  encrypted: {dot_port: 853, doh_port: 8443, certificate: $dir/cert, private_key: $dir/key}
  upstream: ["192.168.50.1:5353"]
  virtual_ip: {enabled: true, mode: lan, pool_start: 192.168.50.240, pool_end: 192.168.50.241}
gateway: {enabled: true, default_egress: home}
egress:
  - {name: home, interface: eth0, gateway: 192.168.50.1, id: 1, table: 10531}
  - {name: alt, interface: eth1, gateway: 172.20.0.1, id: 2, table: 10532}
rules:
  - match: {domain_suffix: [selected.test]}
    egress: alt
YAML
reserve=(--confirm-reserved 192.168.50.240-192.168.50.241)
app() { ns gw ./localhost53 "$@" --state-dir "$dir/state"; }
start() {
  ip netns exec "$prefix-gw" ./localhost53 run "${reserve[@]}" --config "$dir/cfg" --state-dir "$dir/state" >>"$dir/log" 2>&1 &
  pid=$!
  for i in {1..80}; do
    kill -0 "$pid" || return 1
    if ns client dig +short +tries=1 +time=1 @192.168.50.2 "${1:-plain.test}" | grep -q '^198.51.100.10$'; then return; fi
    sleep .15
  done
  return 1
}
http() { ns "$1" curl -fsS --noproxy '*' --max-time 3 "http://$2:8000/"; }
real=198.51.100.10
sleep .3
test "$(http other "$real")" = 192.168.50.101
app validate --config "$dir/cfg"
app plan --config "$dir/cfg"
if app run --config "$dir/cfg" >"$dir/noreserve" 2>&1; then exit 1; fi
grep 'confirm-reserved' "$dir/noreserve"
ns other ip addr add 192.168.50.241/32 dev eth0
if timeout 6 ip netns exec "$prefix-gw" ./localhost53 run "${reserve[@]}" --config "$dir/cfg" --state-dir "$dir/state" >"$dir/conflict" 2>&1; then exit 1; fi
cat "$dir/conflict"
grep 'ARP conflict' "$dir/conflict"
ns other ip addr del 192.168.50.241/32 dev eth0
start
ns other dig +tries=1 +time=2 @192.168.50.2 plain.test | grep REFUSED
test "$(http client "$real")" = 192.168.50.100
vip=$(ns client dig +tcp +short @192.168.50.2 selected.test)
test "$vip" = 192.168.50.240
console=http://127.0.0.1:8053
token=$(cat "$dir/state/web.token")
web() { ns gw curl --noproxy '*' -sS --max-time 4 -H "Authorization: Bearer $token" "$@"; }
test "$(ns gw curl -so /dev/null --noproxy '*' -w '%{http_code}' "$console/api/status")" = 401
if ns client curl -fsS --noproxy '*' --max-time 2 http://192.168.50.2:8053/; then exit 1; fi
web -f "$console/api/status" | python3 -c '
import json,sys
s = json.load(sys.stdin)
assert s["Bindings"]["Leases"][0]["VIP"] == "192.168.50.240"
assert s["Stats"]["Total"]["Queries"] >= 2
assert "Owner" not in s and s["Exits"][1]["Effective"] == "alt"
'
cp "$dir/cfg" "$dir/valid"
echo "unknown_field: true" >> "$dir/cfg"
test "$(web -X POST "$console/api/reload" -o /dev/null -w '%{http_code}')" = 422
mv "$dir/valid" "$dir/cfg"
test "$(web -X POST "$console/api/reload" -o /dev/null -w '%{http_code}')" = 204
test "$(http client "$vip")" = 172.20.0.2
ns client ip route show default | grep 192.168.50.1
ns router ip route show | grep -v 192.168.50.0/24 && exit 1
if app run "${reserve[@]}" --config "$dir/cfg"; then exit 1; fi
kill -KILL "$pid"
wait "$pid" || true
start
test "$(web "$console/api/status" -o /dev/null -w '%{http_code}')" = 401
test "$(http client "$vip")" = 172.20.0.2
ns client ip route replace default via 192.168.50.2
test "$(http client "$real")" = 192.168.50.2
ns client python3 - "$dir" <<'PY' &
import pathlib, socket, sys, time
d = pathlib.Path(sys.argv[1])
with socket.create_connection(("198.51.100.10", 8001), timeout=3) as s:
    for i in range(2):
        s.sendall(b"x\n")
        assert s.recv(256).strip() == b"192.168.50.2"
        if not i:
            (d/"ready").touch()
            for j in range(100):
                if (d/"reload").exists(): break
                time.sleep(.1)
            else: raise TimeoutError()
PY
stream=$!
for i in {1..50}; do [[ ! -f "$dir/ready" ]] || break; sleep .1; done
test -f "$dir/ready"
cat >> "$dir/cfg" <<'YAML'
  - match: {cidr: [198.51.100.0/24]}
    egress: alt
YAML
kill -HUP "$pid"
sleep 1
test "$(http client "$real")" = 172.20.0.2
touch "$dir/reload"
wait "$stream"
ns client python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
for ip in ("198.51.100.10", "192.168.50.240"):
    s.sendto(b"ok", (ip, 8002))
    payload, peer = s.recvfrom(256)
    assert peer == (ip, 8002) and payload == b"172.20.0.2", (peer, payload)
PY
ns gw python3 tests/integration/edit.py "$dir/state/web.token"
ns client python3 tests/integration/encrypted.py "$dir/cert"
test "$(ns client dig +short @192.168.50.2 home.test)" = 203.0.113.20
test "$(ns client dig +short @192.168.50.2 split.test)" = 203.0.113.21
ns gw ip link set eth1 down
sleep 2
ns client dig +tries=1 +time=5 @192.168.50.2 split.test | grep SERVFAIL
test "$(ns client dig +short @192.168.50.2 backup.test)" = 203.0.113.20
if http client "$real"; then exit 1; fi
if http client "$vip"; then exit 1; fi
test "$(http other "$real")" = 192.168.50.101
app status
# Simulate a sleeping static host waking after successful preflight. A
# regular UDP send forces neighbour discovery in the isolated test LAN.
ns other ip addr add 192.168.50.240/32 dev eth0
ns other ip neigh flush dev eth0
ns other python3 - <<'PY'
import socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.bind(("192.168.50.240", 0))
    s.sendto(b"wake", ("192.168.50.2", 9999))
PY
for i in {1..60}; do
  if ! kill -0 "$pid" 2>/dev/null; then break; fi
  sleep .1
done
if kill -0 "$pid" 2>/dev/null || wait "$pid"; then exit 1; fi
grep 'ARP conflict for 192.168.50.240' "$dir/log"
if ns gw ip addr show eth0 | grep -q "$vip"; then exit 1; fi
ns other ip addr del 192.168.50.240/32 dev eth0
app cleanup
app cleanup
ns gw nft list table ip unrelated
ns gw ip rule show | grep 11234
ns gw ip addr show eth0 | grep 192.168.50.220
if ns gw ip addr show eth0 | grep -q "$vip"; then exit 1; fi
if ns gw nft list table ip localhost53; then exit 1; fi
reserve=()
# A distinct gateway-only configuration exercises per-client DNS associations,
# ordered source/port/GeoIP matches, a pinned TCP probe and explicit failover.
ns gw ip link set eth1 up
echo '198.51.100.0/24 ZZ' > "$dir/geo"
cat > "$dir/cfg" <<YAML
server:
  lan_interface: eth0
  address: 192.168.50.2/24
  allowed_clients: [192.168.50.100/32]
dns:
  enabled: true
  upstream: ["192.168.50.1:5353"]
gateway: {enabled: true, default_egress: alt}
egress:
  - {name: home, interface: eth0, gateway: 192.168.50.1, id: 1, table: 10531}
  - name: alt
    interface: eth1
    gateway: 172.20.0.1
    source: 172.20.0.2
    probe: 198.51.100.10:8000
    fallback: home
    id: 2
    table: 10532
geo_file: $dir/geo
rules:
  - match: {domain: [selected.test], protocol: tcp, ports: [8000]}
    egress: alt
  - match: {source: [192.168.50.100/32], geoip: [ZZ]}
    egress: home
YAML
# Separate private journal for a new installation after cleanup.
mv "$dir/state" "$dir/previous"
start selected.test
test "$(http client "$real")" = 172.20.0.2
ns gw ip link set eth1 down
sleep 2
test "$(http client "$real")" = 192.168.50.2
ns gw ip link set eth1 up
sleep 2
test "$(http client "$real")" = 172.20.0.2
# A shared real address is ambiguous, so the GeoIP rule now wins.
test "$(ns client dig +short @192.168.50.2 plain.test)" = "$real"
test "$(http client "$real")" = 192.168.50.2
kill -TERM "$pid"
wait "$pid"
if ns gw ip rule | grep -q 'proto 241'; then exit 1; fi
for id in 10531 10532; do
  test -z "$(ns gw ip route show table "$id" 2>/dev/null || true)"
done
# A routed pool is reached via the client's existing test default route
# through gw. No alias or static route is required for the synthetic subnet.
mv "$dir/state" "$dir/associations"
cat > "$dir/cfg" <<YAML
server:
  lan_interface: eth0
  address: 192.168.50.2/24
  allowed_clients: [192.168.50.100/32]
dns:
  enabled: true
  upstream: ["192.168.50.1:5353"]
  virtual_ip: {enabled: true, mode: routed, pool_start: 172.30.53.1, pool_end: 172.30.53.10}
gateway: {enabled: true, default_egress: home}
egress:
  - {name: home, interface: eth0, gateway: 192.168.50.1, id: 1, table: 10531}
  - {name: alt, interface: eth1, gateway: 172.20.0.1, id: 2, table: 10532}
rules:
  - match: {domain_suffix: [selected.test]}
    egress: alt
YAML
ns gw ip route add blackhole 172.30.53.0/24 table 777
if timeout 6 ip netns exec "$prefix-gw" ./localhost53 run --config "$dir/cfg" --state-dir "$dir/state" >"$dir/routed-conflict" 2>&1; then exit 1; fi
grep 'routed pool conflicts' "$dir/routed-conflict"
ns gw ip route del blackhole 172.30.53.0/24 table 777
start
vip=$(ns client dig +short @192.168.50.2 selected.test)
test "$vip" = 172.30.53.1
if ns gw ip -4 addr show | grep -q '172.30.53.'; then exit 1; fi
test "$(http client "$vip")" = 172.20.0.2
if http client 172.30.53.10; then exit 1; fi
test "$(http other "$real")" = 192.168.50.101
kill -TERM "$pid"
wait "$pid"
app cleanup
echo "namespace checks passed"
