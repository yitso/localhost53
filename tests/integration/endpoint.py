"""Offline DNS and TCP/UDP echo fixtures for private namespaces."""
import http.server
import socketserver
import struct
import threading
import sys

class HTTP(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(self.client_address[0].encode())

class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(self.client_address[0].encode(), self.client_address)

class TCP(socketserver.StreamRequestHandler):
    def handle(self):
        for _ in self.rfile:
            self.wfile.write((self.client_address[0] + "\n").encode())

class DNS(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        end = data.index(b"\0", 12) + 5
        reply = data[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0)
        ip = (198, 51, 100, 10)
        if self.server.server_address[1] == 5454:
            ip = (203, 0, 113, 21 if sys.argv[1] == "alt" else 20)
        answer = struct.pack("!HHHIH4B", 0xc00c, 1, 1, 120, 4, *ip)
        sock.sendto(reply + data[12:end] + answer, self.client_address)

for cls, port, handler in [
    (socketserver.ThreadingTCPServer, 8000, HTTP),
    (socketserver.ThreadingTCPServer, 8001, TCP),
    (socketserver.UDPServer, 8002, UDP),
    (socketserver.UDPServer, 5454, DNS),
]:
    server = cls(("198.51.100.10", port), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
socketserver.UDPServer(("0.0.0.0", 5353), DNS).serve_forever()
