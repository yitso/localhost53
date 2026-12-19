"""Black-box virtual Ethernet test. No host NIC, elevated privileges or Internet."""
import http.client
import json
import os
import pathlib
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

assert sys.platform == "darwin" and os.geteuid() != 0
binary, sample = sys.argv[1:3]
guest = bytes.fromhex("525400123456")
gateway = bytes.fromhex("020000005301")
client = socket.inet_aton("10.53.0.2")
server = socket.inet_aton("10.53.0.1")
vip = socket.inet_aton("10.53.0.200")


def send(peer, frame):
    peer.sendall(struct.pack("!I", len(frame)) + frame)


def receive(peer):
    size, = struct.unpack("!I", peer.recv(4, socket.MSG_WAITALL))
    assert 14 <= size <= 1514
    return peer.recv(size, socket.MSG_WAITALL)


def arp(peer, target):
    request = struct.pack("!HHBBH", 1, 0x800, 6, 4, 1)
    packet = b"\xff" * 6 + guest + b"\x08\x06" + request + guest
    # The same MAC with an unauthorized source IP must receive no answer.
    send(peer, packet + socket.inet_aton("10.53.0.3") + bytes(6) + target)
    send(peer, packet + client + bytes(6) + target)
    reply = receive(peer)
    assert reply[:14] == guest + gateway + b"\x08\x06"
    assert reply[20:42] == b"\0\2" + gateway + target + guest + client, reply


def resolve(peer):
    q = struct.pack("!6H", 1234, 256, 1, 0, 0, 0) + b"\x07example\x03com\0\0\1\0\1"
    udp = struct.pack("!4H", 53000, 53, 8 + len(q), 0) + q
    ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0) + client + server
    total = sum(struct.unpack("!10H", ip))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    ip = ip[:10] + struct.pack("!H", total ^ 65535) + ip[12:]
    send(peer, gateway + guest + b"\x08\0" + ip + udp)
    reply = receive(peer)
    assert reply[:14] == guest + gateway + b"\x08\0"
    assert reply[26:34] == server + client
    assert struct.unpack("!HH", reply[34:38]) == (53, 53000)
    assert reply[42:44] == q[:2] and reply[-4:] == vip, reply


def fixture(up):
    query, addr = up.recvfrom(2048)
    answer = struct.pack("!5H", 0x8180, 1, 1, 0, 0)
    record = struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4)
    up.sendto(query[:2] + answer + query[12:] + record + socket.inet_aton("203.0.113.8"), addr)


def exercise(root, up):
    cfg, state = root / "config.yaml", root / "s"
    args = ["--state-dir", state]
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    text = pathlib.Path(sample).read_text()
    cfg.write_text(text.replace("type: system", "type: udp\n      address: 127.0.0.1:" +
                                str(up.getsockname()[1])).replace(":8054", ":" + str(port)))
    run = [binary, "run", "--config", cfg, *args]
    subprocess.run([binary, "validate", *run[2:]], check=True)
    subprocess.run([binary, "plan", *run[2:]], check=True)
    assert not state.exists()
    sock = state / "ethernet.sock"
    proc = subprocess.Popen(run)
    try:
        for _ in range(180):
            if (state / "web.token").is_file():
                break
            assert proc.poll() is None
            time.sleep(0.05)
        with socket.socket(socket.AF_UNIX) as peer:
            peer.settimeout(6)
            peer.connect(str(sock))
            peer.sendall(b"\xff" * 4)
            assert not peer.recv(1)
        with socket.socket(socket.AF_UNIX) as peer:
            peer.settimeout(6)
            peer.connect(str(sock))
            arp(peer, server)
            resolve(peer)
            arp(peer, vip)
            status = json.loads(subprocess.check_output([binary, "status", *args], timeout=8))
            assert status["Userspace"]["Connected"]
            assert status["Bindings"]["Leases"][0]["VIP"] == "10.53.0.200"
            web = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            token = (state / "web.token").read_text().strip()
            for method, path in [("GET", "status"), ("POST", "reload")]:
                web.request(method, "/api/" + path, None if method == "GET" else "{}",
                            {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
                resp = web.getresponse()
                data = resp.read()
                assert resp.status == (200 if method == "GET" else 204), data
                if method == "GET":
                    assert json.loads(data)["Userspace"]["Connected"]
            web.close()
            proc.terminate()
            assert proc.wait(timeout=12) == 0
            assert not peer.recv(1)
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=12)
    for f in [sock, state / "resolver.sock", state / "web.token"]:
        assert not f.exists()
    subprocess.run([binary, "cleanup", *args], check=True)
    assert (state / "userspace.json").is_file()
    print("macOS userspace checks passed: reconnect, ARP, DNS VIP, status, web, reload, cleanup")


with tempfile.TemporaryDirectory(prefix="l53-") as tmp, socket.socket(type=socket.SOCK_DGRAM) as udp:
    udp.bind(("127.0.0.1", 0))
    threading.Thread(target=fixture, args=(udp,), daemon=True).start()
    exercise(pathlib.Path(tmp), udp)
