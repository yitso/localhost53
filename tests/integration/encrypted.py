"""Verify both encrypted LAN listeners using a private test certificate."""
import base64
import http.client
import subprocess
import socket
import ssl
import struct
import sys

ip = "192.168.50.2"
ctx = ssl.create_default_context(cafile=sys.argv[1])
query = struct.pack("!6H", 1234, 256, 1, 0, 0, 0) + b"\x05split\x04test\x00\x00\x01\x00\x01"


def check(response):
    assert response[:2] == query[:2] and response[-4:] == socket.inet_aton("203.0.113.21"), response


conn = http.client.HTTPSConnection(ip, 8443, context=ctx, timeout=5)
conn.request("POST", "/dns-query", query, {"Content-Type": "application/dns-message"})
resp = conn.getresponse()
assert resp.status == 200
check(resp.read())
conn.close()

# Verify both HTTP/2 negotiation and the GET wire format.
encoded = base64.urlsafe_b64encode(query).rstrip(b"=").decode()
response = subprocess.check_output([
    "curl", "--noproxy", "*", "--max-time", "6", "-fsS", "--http2",
    "--cacert", sys.argv[1], "-w", "%{http_version}",
    f"https://{ip}:8443/dns-query?dns={encoded}",
])
assert response[-1:] == b"2", response
check(response[:-1])

ctx.set_alpn_protocols(["dot"])
with socket.create_connection((ip, 853), timeout=5) as sock:
    with ctx.wrap_socket(sock, server_hostname=ip) as tls:
        assert tls.selected_alpn_protocol() == "dot"
        tls.sendall(struct.pack("!H", len(query)) + query)
        with tls.makefile("rb") as stream:
            length, = struct.unpack("!H", stream.read(2))
            check(stream.read(length))
