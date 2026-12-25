"""
A DNS server for tests/e2e/e2e.py that only knows TXT records, and lego's "httpreq" API to set them. It plays the DNS provider.

    python3 mock_dns.py
"""
import json
import socketserver
import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

records: dict[str, set[str]] = {}


class Dns(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        labels, at = [], 12

        while data[at]:
            labels.append(data[at + 1:at + 1 + data[at]].decode("ascii"))
            at += 1 + data[at]

        question, kind = data[12:at + 5], struct.unpack("!H", data[at + 1:at + 3])[0]
        texts = [v.encode("ascii") for v in records.get(".".join(labels).lower(), ())] if kind == 16 else []
        answers = b"".join(struct.pack("!HHHIHB", 0xc00c, 16, 1, 1, len(t) + 1, len(t)) + t for t in texts)
        sock.sendto(data[:2] + struct.pack("!HHHHH", 0x8580, 1, len(texts), 0, 0) + question + answers, self.client_address)


class Api(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        values = records.setdefault(body["fqdn"].rstrip(".").lower(), set())

        if self.headers.get("Authorization") != "Basic ZG5zOmUyZS1kbnMtc2VjcmV0":  # dns:e2e-dns-secret
            self.send_response(401)
        else:
            (values.add if self.path == "/present" else values.discard)(body["value"])
            self.send_response(200)

        self.end_headers()


threading.Thread(target=socketserver.ThreadingUDPServer(("", 53), Dns).serve_forever, daemon=True).start()
ThreadingHTTPServer(("", 8000), Api).serve_forever()
