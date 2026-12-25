"""A service behind TinyPKI's reverse proxy: answers with the request it got, and echoes WebSocket-like connections."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def answer(self) -> None:
        if self.headers.get("Upgrade"):
            self.send_response(101)
            self.send_header("Connection", "Upgrade")
            self.send_header("Upgrade", self.headers["Upgrade"])
            self.end_headers()

            while line := self.rfile.readline():
                self.wfile.write(b"echo " + line)
                self.wfile.flush()

            self.close_connection = True
            return

        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        # http.client reads headers as Latin-1
        headers = {k.lower(): v.encode("latin-1").decode("utf-8") for k, v in self.headers.items()}
        content = json.dumps({"method": self.command, "path": self.path, "headers": headers, "body": body}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    do_GET = do_POST = do_PUT = answer

    def log_message(self, *args) -> None:
        pass


ThreadingHTTPServer(("", 8000), Handler).serve_forever()
