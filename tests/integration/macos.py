"""Exercise the real macOS binary with only unprivileged loopback sockets."""
import http.client
import json
import os
import pathlib
import signal
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

host = "127.0.0.1"
binary = sys.argv[1]
assert sys.platform == "darwin" and os.geteuid() != 0


class Fixture(socketserver.BaseRequestHandler):
    def handle(self):
        q, sock = self.request
        # One question, no EDNS, one A record. Each server gives a distinct IP.
        header = struct.pack("!5H", 0x8180, 1, 1, 0, 0)
        rr = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4)
        sock.sendto(q[:2] + header + q[12:] + rr + self.server.answer, self.client_address)


def query(name):
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    return struct.pack("!6H", 1234, 256, 1, 0, 0, 0) + labels + b"\0\0\1\0\1"


def check(response, ip):
    assert response[:2] == b"\x04\xd2" and response[-4:] == socket.inet_aton(ip), response


def tcp_query(sock, name, ip):
    wire = query(name)
    sock.sendall(struct.pack("!H", len(wire)) + wire)
    with sock.makefile("rb") as stream:
        size, = struct.unpack("!H", stream.read(2))
        check(stream.read(size), ip)


def port():
    with socket.socket() as sock:
        sock.bind((host, 0))
        return sock.getsockname()[1]


def exercise(folder):
    state = folder / "state"
    config = folder / "example.yaml"
    cert, key = folder / "cert.pem", folder / "key.pem"
    tls_config = folder / "test.cnf"
    tls_config.write_text("[req]\ndistinguished_name=dn\nprompt=no\nx509_extensions=ext\n"
                          "[dn]\nCN=localhost\n[ext]\nsubjectAltName=IP:127.0.0.1\n")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                    "-config", tls_config, "-keyout", key, "-out", cert], check=True,
                   stderr=subprocess.PIPE)
    tls = ssl.create_default_context(cafile=str(cert))
    dns, web, dot, doh = port(), port(), port(), port()
    first, second = "192.0.2.10", "192.0.2.11"
    servers = []
    for ip in [first, second]:
        server = socketserver.UDPServer((host, 0), Fixture)
        server.answer = socket.inet_aton(ip)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
    config.write_text(f"""mode: resolver
server:
  lan_interface: lo0
  address: 127.0.0.1/32
  allowed_clients: [127.0.0.1/32]
dns:
  port: {dns}
  encrypted:
    certificate: "{cert}"
    private_key: "{key}"
    dot_port: {dot}
    doh_port: {doh}
  resolvers:
    - {{name: first, type: udp, address: "127.0.0.1:{servers[0].server_address[1]}", interface: lo0}}
    - {{name: second, type: udp, address: "127.0.0.1:{servers[1].server_address[1]}"}}
  default_resolver: first
  rules:
    - match: {{domain_suffix: [split.test]}}
      resolver: second
web:
  listen: 127.0.0.1:{web}
  allow_reload: true
  allow_edit: true
""")
    args = ["--state-dir", state]
    run = [binary, "run", "--config", config, *args]

    def status():
        return json.loads(subprocess.check_output([binary, "status", *args], timeout=10))

    def api(path, data=None, code=200):
        conn = http.client.HTTPConnection(host, web, timeout=6)
        token = (state / "web.token").read_text().strip()
        headers = {"Authorization": "Bearer " + token, "Content-Type": "application/json"}
        conn.request("GET" if data is None else "POST", "/api/" + path,
                     None if data is None else json.dumps(data), headers)
        r = conn.getresponse()
        body = r.read()
        conn.close()
        assert r.status == code, (r.status, body)
        return json.loads(body) if code == 200 else None

    for action in ["validate", "plan"]:
        subprocess.run([binary, action, "--config", config, *args], check=True)
    assert not state.exists()
    with socket.socket() as occupied:
        occupied.bind((host, dns))
        occupied.listen()
        assert subprocess.run(run, timeout=8).returncode != 0
        with socket.create_connection((host, dns), timeout=2):
            pass
    proc = subprocess.Popen(run)
    try:
        for _ in range(120):
            if (state / "web.token").is_file():
                break
            assert proc.poll() is None
            time.sleep(0.05)
        assert status()["ResolverOnly"]
        assert subprocess.run(run, timeout=8).returncode != 0
        assert subprocess.run([binary, "cleanup", *args], timeout=8).returncode != 0
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(3)
            udp.sendto(query("plain.test"), (host, dns))
            check(udp.recv(512), first)
        with socket.create_connection((host, dns), timeout=3) as sock:
            tcp_query(sock, "a.split.test", second)
        with socket.create_connection((host, dot), timeout=3) as sock:
            with tls.wrap_socket(sock, server_hostname=host) as secure:
                tcp_query(secure, "split.test", second)
        conn = http.client.HTTPSConnection(host, doh, context=tls, timeout=4)
        conn.request("POST", "/dns-query", query("plain.test"),
                     {"Content-Type": "application/dns-message"})
        check(conn.getresponse().read(), first)
        conn.close()
        assert api("trace", {"Client": host, "Domain": "split.test"})["Resolver"] == "second"
        doc = api("config")
        doc["Config"]["dns"]["default_resolver"] = "second"
        api("config/save", doc)
        api("config/save", doc, 409)
        assert (state / "web.previous.yaml").exists()
        with socket.create_connection((host, dns), timeout=3) as sock:
            tcp_query(sock, "plain.test", second)
        config.write_text(config.read_text() + "\ngateway: {enabled: true}\n")
        api("reload", {}, 422)
        assert status()["DNS"]["DefaultResolver"] == "second"
        assert api("status")["Stats"]["Total"]["Queries"] >= 5
    finally:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=10) == 0
        for server in servers:
            server.shutdown()
            server.server_close()
    assert not (state / "web.token").exists() and not (state / "resolver.sock").exists()
    sentinel = state / "unrelated"
    sentinel.write_text("preserve")
    for _ in range(2):
        subprocess.run([binary, "cleanup", *args], check=True)
    assert sentinel.read_text() == "preserve"
    # Reuse only loopback sockets and a local fixture for a real SNI process.
    # The application cannot initiate an outbound TCP connection in this test.
    with socketserver.UDPServer((host, 0), Fixture) as upstream:
        upstream.answer = socket.inet_aton(first)
        threading.Thread(target=upstream.serve_forever, daemon=True).start()
        config.write_text(f"""mode: sni
server: {{lan_interface: lo0, address: 127.0.0.1/32, allowed_clients: [127.0.0.1/32]}}
dns:
  port: {dns}
  upstream: ["127.0.0.1:{upstream.server_address[1]}"]
sni: {{https_port: {dot}, http_port: {doh}}}
egress: [{{name: direct, interface: system}}]
rules:
  - match: {{domain_suffix: [selected.test]}}
    egress: direct
web: {{listen: 127.0.0.1:{web}, allow_reload: true}}
""")
        proc = subprocess.Popen(run)
        try:
            for _ in range(120):
                if (state / "web.token").is_file():
                    break
                assert proc.poll() is None
                time.sleep(.05)
            assert status()["AddressMode"] == "sni"
            assert api("trace", {"Client": host, "Domain": "selected.test"})["Egress"] == "direct"
            with socket.create_connection((host, dns), timeout=3) as sock:
                tcp_query(sock, "selected.test", host)
            with socket.create_connection((host, dns), timeout=3) as sock:
                tcp_query(sock, "notselected.test", first)
            conn = http.client.HTTPConnection(host, doh, timeout=3)
            conn.request("GET", "/", headers={"Host": "notselected.test"})
            assert conn.getresponse().status == 403
            conn.close()
            with socket.create_connection((host, dot), timeout=3) as sock:
                sock.sendall(b"no TLS")
                assert not sock.recv(1)
        finally:
            proc.terminate()
            assert proc.wait(timeout=10) == 0
            upstream.shutdown()
    print("macOS unprivileged resolver and SNI loopback checks passed")


with tempfile.TemporaryDirectory(prefix="l53-") as tmp:
    exercise(pathlib.Path(tmp))
