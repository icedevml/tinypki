"""
Services that TinyPKI talks to, for tests/e2e/e2e.py; runs in the TinyPKI image:

    python3 mock_services.py <hostname> <HTTPS port> <directory with cert.pem and key.pem>

- an OpenID Connect provider at /oidc, and an OAuth 2.0 provider with an API like GitHub's at /github;
- Twilio's API for sending SMS;
- an SMTP server with STARTTLS on port 587.

/control/user sets who "signs in" next (there's no login page), /control/messages lists the received messages.
"""
import base64
import hashlib
import json
import secrets
import socketserver
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, parse_qsl, unquote, urlencode, urlsplit

import jwt
from cryptography.hazmat.primitives.asymmetric import ec

HOST, PORT, FILES = sys.argv[1], int(sys.argv[2]), sys.argv[3]
BASE = f"https://{HOST}:{PORT}"
CLIENT_ID, CLIENT_SECRET = "tinypki", "e2e:secret/+"
TWILIO = ("AC00000000000000000000000000000000", "e2e-twilio-token")

KEY = ec.generate_private_key(ec.SECP256R1())
JWK = {**json.loads(jwt.algorithms.ECAlgorithm.to_jwk(KEY.public_key())), "kid": "e2e", "use": "sig"}

user, codes, tokens, messages = {}, {}, {}, []


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status: int, body=None, **headers):
        content = json.dumps(body).encode() if body is not None else b""
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def body(self) -> bytes:
        return self.rfile.read(int(self.headers.get("Content-Length", 0)))

    def basic_auth(self) -> tuple | None:
        kind, _, value = self.headers.get("Authorization", "").partition(" ")
        return tuple(base64.b64decode(value).decode().split(":", 1)) if kind == "Basic" else None

    def do_GET(self):
        url = urlsplit(self.path)
        query = dict(parse_qsl(url.query))
        bearer = tokens.get(self.headers.get("Authorization", "").removeprefix("Bearer "))

        if url.path == "/oidc/.well-known/openid-configuration":
            return self.reply(200, {
                "issuer": f"{BASE}/oidc", "authorization_endpoint": f"{BASE}/oidc/authorize",
                "token_endpoint": f"{BASE}/oidc/token", "jwks_uri": f"{BASE}/oidc/jwks",
                "userinfo_endpoint": f"{BASE}/oidc/userinfo"})
        if url.path == "/oidc/jwks":
            return self.reply(200, {"keys": [JWK]})
        if url.path in ("/oidc/authorize", "/github/authorize"):
            assert query["client_id"] == CLIENT_ID and query["response_type"] == "code", query
            assert query["code_challenge_method"] == "S256", query
            answer = {"state": query["state"]}
            if url.path.startswith("/oidc"):
                answer["iss"] = user.get("iss", f"{BASE}/oidc")
            if "deny" in user:
                answer["error"] = "access_denied"
            else:
                answer["code"] = secrets.token_urlsafe(16)
                codes[answer["code"]] = {**query, "user": dict(user)}
            return self.reply(302, Location=f"{query['redirect_uri']}?{urlencode(answer)}")
        if url.path == "/control/messages":
            return self.reply(200, messages)
        if bearer is None:
            return self.reply(401, {"message": "Bad credentials"})
        if url.path == "/oidc/userinfo":
            return self.reply(200, {"sub": bearer["sub"], **bearer.get("userinfo", {})})
        if url.path.startswith("/github/api/") and self.headers.get("User-Agent"):
            name = url.path.rpartition("/")[2]
            if name in bearer:
                return self.reply(200, bearer[name])
        return self.reply(404, {"message": "Not Found"})

    def do_POST(self):
        body = self.body()

        if self.path == "/control/user":
            user.clear()
            user.update(json.loads(body))
            return self.reply(200, {})

        form = {k: v[0] for k, v in parse_qs(body.decode()).items()}

        if self.path == f"/2010-04-01/Accounts/{TWILIO[0]}/Messages.json":
            if self.basic_auth() != TWILIO:
                return self.reply(401, {"message": "Authenticate"})
            if form["To"] == "+15005550001":
                return self.reply(400, {"code": 21211, "message": "Invalid 'To' Phone Number"})
            messages.append({"to": form["To"], "from": form["From"], "text": form["Body"]})
            return self.reply(201, {"sid": "SM1"})

        if self.path in ("/oidc/token", "/github/token"):
            is_oidc = self.path.startswith("/oidc")
            client = self.basic_auth() if is_oidc else (form.get("client_id"), form.get("client_secret"))
            if client is None or tuple(map(unquote, client) if is_oidc else client) != (CLIENT_ID, CLIENT_SECRET):
                # GitHub reports errors with status 200
                return self.reply(401 if is_oidc else 200, {"error": "invalid_client"})
            code = codes.pop(form["code"], None)
            challenge = base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"].encode()).digest()).decode().rstrip("=")
            if not code or code["redirect_uri"] != form["redirect_uri"] or code["code_challenge"] != challenge:
                return self.reply(400, {"error": "invalid_grant"})
            token = secrets.token_urlsafe(16)
            tokens[token] = code["user"]
            answer = {"access_token": token, "token_type": "bearer"}
            if is_oidc:
                now = int(time.time())
                claims = {"iss": f"{BASE}/oidc", "aud": CLIENT_ID, "iat": now, "exp": now + 60, "nonce": code["nonce"],
                          "sub": code["user"]["sub"], **code["user"].get("claims", {})}
                key = ec.generate_private_key(ec.SECP256R1()) if code["user"].get("forged") else KEY
                answer["id_token"] = jwt.encode(claims, key, algorithm="ES256", headers={"kid": "e2e"})
            return self.reply(200, answer)

        return self.reply(404, {"message": "Not Found"})


def tls_context() -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(f"{FILES}/cert.pem", f"{FILES}/key.pem")
    return context


class Smtp(socketserver.BaseRequestHandler):
    def handle(self):
        sock, encrypted, authenticated, to = self.request, False, False, None
        stream = sock.makefile("rwb")

        def say(line: str) -> None:
            stream.write(line.encode() + b"\r\n")
            stream.flush()

        say("220 mock")

        while line := stream.readline().decode().strip():
            command = line.upper()

            if command.startswith("EHLO"):
                say("250-mock")
                say("250 AUTH PLAIN" if encrypted else "250 STARTTLS")
            elif command == "STARTTLS":
                say("220 go")
                sock = tls_context().wrap_socket(sock, server_side=True)
                stream, encrypted = sock.makefile("rwb"), True
            elif command.startswith("AUTH PLAIN") and encrypted:
                authenticated = base64.b64decode(line.split()[2]) == b"\0mailer\0e2e-smtp"
                say("235 ok" if authenticated else "535 no")
            elif command.startswith(("MAIL", "RCPT")) and authenticated:
                to = line.partition("<")[2].partition(">")[0]
                say("250 ok")
            elif command == "DATA" and authenticated:
                say("354 go")
                content = b""
                while (part := stream.readline()) != b".\r\n":
                    content += part
                messages.append({"to": to, "text": content.decode()})
                say("250 ok")
            elif command in ("NOOP", "RSET"):
                say("250 ok")
            elif command == "QUIT":
                say("221 bye")
                return
            else:
                say("503 no")


class SmtpServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


threading.Thread(target=SmtpServer(("", 587), Smtp).serve_forever, daemon=True).start()
server = ThreadingHTTPServer(("", PORT), Handler)
server.socket = tls_context().wrap_socket(server.socket, server_side=True)
print("ready", flush=True)
server.serve_forever()
