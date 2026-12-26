#!/usr/bin/env python3
"""
End-to-end test of the TinyPKI bundle and attach mode, against real containers.

    python3 tests/e2e/e2e.py                 # build the images from this repository
    python3 tests/e2e/e2e.py --no-build      # use the images that exist already (TINYPKI_VERSION, default: 4)
    python3 tests/e2e/e2e.py --keep          # leave the containers running on failure, for debugging

Needs Docker with Compose (volume subpath support) and the `openssl` command. Uses its own compose projects,
ports and networks, and removes everything it created when it's done.

Bundle: fresh install with automatic bootstrap; first administrator onboarded through the printed invitation;
renewal of Caddy's certificate; sign-in through Caddy with and without a certificate; the panel apart from the extranet, whose
reverse proxies reach nothing but the DMZ, which can't use the API even with an administrator's certificate; frontend and API routing; API used by the frontend;
cross-site requests refused; Step CA's configuration (provisioners, webhooks, name policy, administrators), also after a
restart of Step CA; regular user denied; immediate revocation of an administrator certificate; CRL verified with openssl; reserved names refused;
provisioners with RSA, P-521 and Ed25519 keys; examples in the API's documentation;
doctor; backup, `down -v`, restore, and the same administrator certificate working again.

Attach: an "existing" Step CA with PostgreSQL in its own network, database grants from docs/attach.md, TinyPKI
started with compose.attach.yml, existing certificates indexed, bootstrap, sign-in through Caddy, doctor --deep.

Access: a bundle with its own CA name whose Caddy uses TINYPKI_PUBLIC_ACME (Step CA's ACME stands in for a public one);
ACME published at the panel's address; certificates without access to the panel; operators; identity providers, self-service, one-time codes and blocked
accounts, against mock_services.py.

Wildcard: a bundle whose portal and services have wildcard certificates from TINYPKI_PUBLIC_ACME with dns-01 (Step CA again),
against mock_dns.py.
"""
import argparse
import base64
import http.client
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

HOST = "tinypki.localhost"  # the default hostnames
ADMIN_HOST = "admin.tinypki.localhost"
HTTPS_PORT = 19443
ADMIN_PORT = 19449
HTTP_PORT = 19080
STEPCA_PORT = 19000
SERVICES_PORT = 19452

BUNDLE_PROJECT = "tinypki-e2e"
ATTACH_PROJECT = "tinypki-e2e-attach"
ATTACH_HOST = "pki.e2e.test"
ATTACH_HTTPS_PORT = 19445
ATTACH_ADMIN_PORT = 19450  # the panel at the same hostname
ATTACH_HTTP_PORT = 19082
ATTACH_SERVICES_PORT = 19453
ATTACH_NETWORK = "tinypki-e2e-ext"
EXT_DB = "tinypki-e2e-ext-db"
EXT_CA = "tinypki-e2e-ext-ca"
ACCESS_PROJECT = "tinypki-e2e-access"
ACCESS_HOST = "access.e2e.test"
ACCESS_ADMIN_HOST = "panel.e2e.test"
ACCESS_HTTPS_PORT = 19447
ACCESS_ADMIN_PORT = 19451
ACCESS_HTTP_PORT = 19084
ACCESS_SERVICES_PORT = 19454
WILDCARD_PROJECT = "tinypki-e2e-wildcard"
WILDCARD_DOMAIN = "wild.test"
WILDCARD_HOST, WILDCARD_SERVICE_HOST = f"pki.{WILDCARD_DOMAIN}", f"app.{WILDCARD_DOMAIN}"
WILDCARD_HTTPS_PORT = 19455
WILDCARD_ADMIN_PORT = 19456
WILDCARD_HTTP_PORT = 19086
WILDCARD_SERVICES_PORT = 19457
ACME_CLIENT = "tinypki-e2e-acme-client"
ACME_CLIENT_HOST = "server.e2e.test"
ACME_CLIENT_PORT = 19448
MOCK = "tinypki-e2e-mock"
MOCK_HOST = "mock.e2e.test"
MOCK_PORT = 19446
ECHO = "tinypki-e2e-echo"
def pinned_image(name: str) -> str:
    """The same image, with its digest, that compose.yml uses."""
    return re.search(rf"image: ({name}:\S+@sha256:\w+)", open(os.path.join(ROOT, "compose.yml")).read()).group(1)


POSTGRES_IMAGE, CADDY_IMAGE = pinned_image("postgres"), pinned_image("caddy")
# services behind Caddy: with a certificate from the "public" CA, and with ones that TinyPKI issues
SERVICE_HOST = "grafana.e2e.test"
SERVICE_TLS_HOST = "wiki.access.localhost"
ATTACH_SERVICE_HOST = "service.e2e.test"

# resolve the test hostnames to localhost without touching /etc/hosts
TEST_HOSTS = (HOST, ADMIN_HOST, ATTACH_HOST, ACCESS_HOST, ACCESS_ADMIN_HOST, ACME_CLIENT_HOST, MOCK_HOST, SERVICE_HOST,
              SERVICE_TLS_HOST, ATTACH_SERVICE_HOST, WILDCARD_HOST, WILDCARD_SERVICE_HOST)
_getaddrinfo = socket.getaddrinfo
socket.getaddrinfo = lambda host, *a, **k: _getaddrinfo("127.0.0.1" if host in TEST_HOSTS else host, *a, **k)


class TestFailure(AssertionError):
    pass


# --- helpers ---

def log(msg: str) -> None:
    print(msg, flush=True)


@contextmanager
def step(name: str):
    log(f"--- {name}")
    started = time.monotonic()
    yield
    log(f"    ok ({time.monotonic() - started:.1f}s)")


def check(condition: bool, message: str) -> None:
    if not condition:
        raise TestFailure(message)


def run(cmd: list[str], *, env: dict | None = None, check_rc: bool = True, input: str | None = None,
        timeout: float = 900) -> subprocess.CompletedProcess:
    res = subprocess.run(cmd, cwd=ROOT, env={**os.environ, **(env or {})}, input=input, text=True,
                         capture_output=True, timeout=timeout)
    if check_rc and res.returncode != 0:
        raise TestFailure(f"Command failed ({res.returncode}): {' '.join(cmd)}\n{res.stdout}\n{res.stderr}")
    return res


class Compose:
    def __init__(self, project: str, files: list[str], env: dict):
        self.project, self.files, self.env = project, files, env

    def __call__(self, *args: str, **kw) -> subprocess.CompletedProcess:
        cmd = ["docker", "compose", "-p", self.project]
        for f in self.files:
            cmd += ["-f", f]
        return run(cmd + list(args), env=self.env, **kw)

    def logs(self, service: str) -> str:
        return self("logs", "--no-log-prefix", service, check_rc=False).stdout


def wait_until(fn, what: str, timeout: float = 180, interval: float = 2):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            result = fn()
            if result:
                return result
        except Exception as e:  # noqa
            last = e
        time.sleep(interval)
    raise TestFailure(f"Timed out waiting for {what}" + (f": {last}" if last else ""))


class Http:
    def __init__(self, base: str, cafile: str | None):
        self.base, self.cafile = base, cafile

    def request(self, method: str, path: str, *, cert: tuple[str, str] | None = None, body: dict | None = None,
                headers: dict | None = None):
        if self.base.startswith("https"):
            ctx = ssl.create_default_context(cafile=self.cafile) if self.cafile else ssl._create_unverified_context()
            if cert:
                ctx.load_cert_chain(*cert)
        else:
            ctx = None

        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={**({"Content-Type": "application/json"} if data else {}),
                                              **(headers or {})})
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx),
                                             _NoRedirect()) if ctx else urllib.request.build_opener(_NoRedirect())
        try:
            with opener.open(req, timeout=30) as res:
                return res.status, res.read(), dict(res.headers)
        except urllib.error.HTTPError as e:
            return e.code, e.read(), dict(e.headers)

    def json(self, method: str, path: str, *, expect: int = 200, **kw):
        status, content, _ = self.request(method, path, **kw)

        if status == 429 and expect != 429:
            # the tests redeem more codes per minute than one address may; which is tested on its own
            def retried() -> bool:
                nonlocal status, content
                status, content, _ = self.request(method, path, **kw)
                return status != 429

            wait_until(retried, "the rate limit to pass", timeout=90)

        check(status == expect, f"{method} {path}: expected HTTP {expect}, got {status}: {content[:300]!r}")
        return json.loads(content) if content else None


class TinyPKI(Http):
    """Sends requests for the API to the panel's address, and what users without a certificate use to the extranet."""

    def __init__(self, extranet: str, panel: str):
        self.panel = Http(panel, None)
        super().__init__(extranet, None)

    @property
    def cafile(self) -> str | None:
        return self.panel.cafile

    @cafile.setter
    def cafile(self, value: str | None) -> None:
        self.panel.cafile = self._cafile = value

    def site(self, path: str) -> Http:
        """The extranet as an object of its own: this one would send the request on to the panel again."""
        for_panel = path.startswith(("/api/", "/acme", "/public/docs", "/openapi.json")) and path != "/api/me"
        return self.panel if for_panel else Http(self.base, self.cafile)

    def request(self, method: str, path: str, **kw):
        return self.site(path).request(method, path, **kw)

    def wait_ready(self, what: str) -> None:
        """Both addresses: each has a reverse proxy of its own, which starts once it has a certificate."""
        wait_until(lambda: self.request("GET", "/public/healthz")[0] == 200, f"{what} (the portal)")
        # refused without a certificate, but by TinyPKI
        wait_until(lambda: self.panel.request("GET", "/")[0] == 401, f"{what} (the panel)")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def no_answer(http: Http, path: str = "/", hostname: str | None = None) -> bool:
    """Whether the server refuses somebody without a certificate during the TLS handshake, and never gets to HTTP."""
    host, port = http.base.removeprefix("https://").split(":")
    ctx = ssl._create_unverified_context()

    with socket.create_connection(("127.0.0.1", int(port)), timeout=10) as sock:
        try:
            # with TLS 1.3, the client only learns it when it reads
            with ctx.wrap_socket(sock, server_hostname=hostname or host) as tls:
                tls.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nAccept: text/html\r\n\r\n".encode())
                return tls.recv(1) == b""
        except (ConnectionResetError, ssl.SSLError) as e:
            return isinstance(e, ConnectionResetError) or "alert" in str(e).lower() or isinstance(e, ssl.SSLEOFError)


def redirected(http: Http, path: str, port: int, host: str) -> bool:
    """Whether plain HTTP says nothing but that the same address is at the services' port."""
    status, content, headers = http.request("GET", path, headers={"Host": host})
    return (status, content, headers.get("Location")) == (302, b"", f"https://{host}:{port}{path}")


def check_gateway(dc: Compose) -> None:
    """Every TLS connection to the services' reverse proxy needs a certificate, in the configuration that is really in use."""
    config = json.loads(dc("exec", "-T", "gateway", "cat", "/config/caddy/autosave.json").stdout)
    servers = config["apps"]["http"]["servers"].values()
    check([s["listen"] for s in servers] == [[":443"]], f"the gateway listens at: {servers}")
    policies = [p for s in servers for p in s["tls_connection_policies"]]
    check(policies and all(p["client_authentication"]["mode"] == "require_and_verify" for p in policies)
          and "match" not in policies[-1], f"the gateway's TLS: {policies}")


def openssl(*args: str, input: str | None = None) -> str:
    return run(["openssl", *args], input=input).stdout


def new_csr(workdir: str, name: str, subject: str, san: str) -> tuple[str, str]:
    """For the default key algorithm of blueprints, ECDSA/P-384/SHA-384."""
    key = os.path.join(workdir, f"{name}.key")
    csr = os.path.join(workdir, f"{name}.csr")
    openssl("ecparam", "-genkey", "-name", "secp384r1", "-noout", "-out", key)
    openssl("req", "-new", "-utf8", "-sha384", "-key", key, "-subj", subject, "-addext", f"subjectAltName={san}", "-out", csr)
    return key, csr


def redeem_client_side(http: Http, workdir: str, code: str, name: str, subject: str, san: str) -> tuple[str, str]:
    key, csr = new_csr(workdir, name, subject, san)
    init = http.json("POST", "/public/api/redeem/init", body={"redeem_code": code})
    check(init["requirements"]["keygen_flow"] == "CLIENT_SIDE", f"unexpected flow: {init['requirements']}")
    res = http.json("POST", "/public/api/redeem/client-side",
                    body={"token": init["token"], "csr": open(csr).read()})
    cert = os.path.join(workdir, f"{name}.pem")
    open(cert, "w").write(res["certChain"])
    return cert, key


def serial_of(cert: str) -> str:
    out = openssl("x509", "-in", cert, "-noout", "-serial")
    return str(int(out.strip().split("=")[1], 16))


def invitation_code(output: str) -> str:
    m = re.findall(r"Enter the code: ([A-Z0-9-]+)", output)
    check(bool(m), f"no invitation code in the bootstrap output:\n{output[-2000:]}")
    return m[-1]


def server_cert(port: int, host: str) -> str:
    ctx = ssl._create_unverified_context()
    with socket.create_connection(("127.0.0.1", port), timeout=10) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            return ssl.DER_cert_to_PEM_cert(tls.getpeercert(binary_form=True))


def server_serial(port: int, host: str) -> int:
    return int(openssl("x509", "-noout", "-serial", input=server_cert(port, host)).strip().split("=")[1], 16)


def check_server_key(port: int, host: str) -> None:
    text = openssl("x509", "-noout", "-text", input=server_cert(port, host))
    check("P-384" in text, f"key of Caddy's certificate: {text}")


# --- bundle ---

def test_bundle(args, workdir: str) -> None:
    backups = os.path.join(workdir, "backups")
    os.makedirs(backups)
    env = {"TINYPKI_HOSTNAME": "", "TINYPKI_PORTAL_PORT": str(HTTPS_PORT), "TINYPKI_HTTP_PORT": str(HTTP_PORT), "TINYPKI_ADMIN_PORT": str(ADMIN_PORT),
           "TINYPKI_SERVICES_PORT": str(SERVICES_PORT), "STEPCA_PORT": str(STEPCA_PORT), "TINYPKI_BACKUP_DIR": backups}
    files = ["compose.yml"] + (["compose.build.yml"] if args.build else [])
    dc = Compose(BUNDLE_PROJECT, files, env)
    https = TinyPKI(f"https://{HOST}:{HTTPS_PORT}", f"https://{ADMIN_HOST}:{ADMIN_PORT}")
    panel, portal = https.panel, Http(https.base, None)
    http = Http(f"http://{HOST}:{HTTP_PORT}", None)

    try:
        with step("bundle: start from scratch"):
            dc("up", "-d", *(["--build"] if args.build else []), "--wait", timeout=1800)
            ps = dc("ps", "-a", "--format", "json").stdout
            states = {json.loads(line)["Service"]: json.loads(line)["State"] for line in ps.splitlines() if line}
            check(states.get("bootstrap") == "exited" and
                  {states.get(s) for s in ("caddy-admin", "caddy-portal", "caddy-http", "gateway", "dmz")} == {"running"} and "wildcard" not in states,
                  f"services: {states}")

        with step("bundle: bootstrap output, Caddy certificate"):
            boot = dc.logs("bootstrap")
            check("Created provisioner 'tinypki'" in boot and "WARNING" not in boot, boot[-2000:])
            check("Replaced the P-256 key of provisioner 'admin'" in boot, boot[-2000:])
            check("Created blueprint 'admin' for administrators" in boot, boot[-2000:])
            code = invitation_code(boot)
            fingerprint = re.search(r"root fingerprint \(SHA-256\): ([0-9a-f]{64})", boot).group(1)
            https.wait_ready("Caddy to serve TinyPKI")

            status, roots, _ = https.request("GET", "/public/api/roots.pem")
            root = os.path.join(workdir, "root.pem")
            open(root, "wb").write(roots)
            got = openssl("x509", "-in", root, "-noout", "-fingerprint", "-sha256").split("=")[1].strip()
            check(got.replace(":", "").lower() == fingerprint, "served root doesn't match the bootstrap fingerprint")
            https.cafile = portal.cafile = root
            https.request("GET", "/public/healthz")  # Caddy's certificate now verified against the root
            check_server_key(HTTPS_PORT, HOST)
            panel.request("GET", "/")
            check_server_key(ADMIN_PORT, ADMIN_HOST)
            check(f"panel at {panel.base}" in boot, boot[-2000:])

        with step("bundle: Caddy reloads a renewed certificate"):
            sites = ((HTTPS_PORT, HOST), (ADMIN_PORT, ADMIN_HOST))
            old = [server_serial(*site) for site in sites]
            dc("exec", "-T", "webapp", "rm", "/run/tinypki/admin/server.pem", "/run/tinypki/portal/server.pem")
            dc("restart", "webapp")
            for site, serial in zip(sites, old):
                wait_until(lambda: server_serial(*site) != serial, f"the new certificate at {site}", timeout=120)
            https.wait_ready("TinyPKI after the restart")

        with step("bundle: first administrator signs in"):
            adm = redeem_client_side(https, workdir, code, "adm", "/CN=tinyadmin", "DNS:tinyadmin")
            crl_dp = openssl("x509", "-in", adm[0], "-noout", "-ext", "crlDistributionPoints")
            check(f"URI:http://{HOST}/public/api/crl" in crl_dp, f"unexpected CRL DP: {crl_dp}")
            admins = https.json("GET", "/api/admins", cert=adm)["admins"]
            check([a["identity"] for a in admins] == ["tinyadmin"], f"admins: {admins}")
            check(https.request("GET", "/api/admins")[0] == 401, "no certificate must be rejected")
            status, _, _ = https.request("POST", "/public/api/redeem/init", body={"redeem_code": code})
            check(status == 403, f"reused invitation code must be rejected, got {status}")

        with step("bundle: frontend and API are separate"):
            scripts = {}
            for site, paths, kw in ((portal, ("/", "/access", "/certificates/123"), {}),
                                    (panel, ("/", "/certificates/123", "/ui/x509/certificates"), {"cert": adm})):
                for path in paths:
                    status, content, headers = site.request("GET", path, **kw)
                    check(status == 200 and b'<div id="root">' in content, f"{path}: {status} {content[:200]!r}")
                    check("script-src 'self'" in headers.get("Content-Security-Policy", ""), f"{path}: no CSP")
                script = scripts[site] = re.search(r'src="(/assets/[^"]+[.]js)"', content.decode()).group(1)
                check(site.request("GET", script, **kw)[0] == 200, f"{script} must be served")
                check(site.request("GET", "/assets/missing.js", **kw)[0] == 404, "missing assets must not fall back to the page")
            # the API documentation comes with the image and loads nothing from other hosts
            status, content, headers = panel.request("GET", "/public/docs", cert=adm)
            check(status == 200 and not re.search(rb"(https?:)?//[a-z]", content), f"docs: {status} {content[:300]!r}")
            check("script-src 'self'" in headers.get("Content-Security-Policy", ""), "docs: no CSP")
            for asset in re.findall(r'(?:src|href)="(/public/docs/[^"]+)"', content.decode()):
                check(panel.request("GET", asset, cert=adm)[0] == 200, f"{asset} must be served")
            for site, path in ((portal, "/"), (portal, "/public/healthz"), (panel, "/"), (panel, "/public/docs")):
                # it would keep users from downloading the root, unless it's turned on
                check("Strict-Transport-Security" not in site.request("GET", path)[2], f"{path}: HSTS by default")

        with step("bundle: the portal's files are compressed when the image is built"):
            script = scripts[portal]
            original = portal.request("GET", script)[1]
            for accept, encoding in (("gzip, deflate, br, zstd", "br"), ("br", "br"), ("gzip, zstd", None), ("br;q=0", None)):
                status, content, headers = portal.request("GET", script, headers={"Accept-Encoding": accept})
                check((status, headers.get("Content-Encoding"), headers["Vary"]) == (200, encoding, "Accept-Encoding"), f"{accept}: {headers}")
                check(len(content) < len(original) / 2 if encoding else content == original, f"{accept}: {len(content)} of {len(original)}")

        with step("bundle: a flood from outside has limits"):
            for service, memory in {"caddy-portal": 512, "gateway": 512, "caddy-http": 512, "dmz": 512, "webapp": 1024, "db": 0}.items():
                host = json.loads(run(["docker", "inspect", dc("ps", "-q", service).stdout.strip()]).stdout)[0]["HostConfig"]
                check(host["Memory"] == memory << 20 and host["LogConfig"]["Config"].get("max-size") == "20m", f"{service}: {host}")

        with step("bundle: unfinished requests don't hold the portal"):
            def connect() -> ssl.SSLSocket:
                # with little room for what isn't read
                sock = socket.socket()
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
                sock.settimeout(30)
                sock.connect(("127.0.0.1", HTTPS_PORT))
                return ssl.create_default_context(cafile=root).wrap_socket(sock, server_hostname=HOST)

            def ask(path: str, *headers: str) -> ssl.SSLSocket:
                conn = connect()
                conn.sendall("\r\n".join([f"GET {path} HTTP/1.1", f"Host: {HOST}:{HTTPS_PORT}", *headers, "", ""]).encode())
                return conn

            # more than the DMZ has connections to the webapp; the announced content never comes
            held = [ask(f"/public/api/{name}", "Content-Length: 10") for name in ("roots.pem", "intermediates.pem", "crl") for _ in range(20)]
            time.sleep(1)
            for path in ("/public/api/redeem/providers", "/public/api/roots.pem", "/public/api/crl"):
                started_at = time.monotonic()
                check(portal.request("GET", path)[0] == 200, path)
                check(time.monotonic() - started_at < 5, f"{path} took {time.monotonic() - started_at:.1f} s")
            for conn in held:
                conn.close()

        with step("bundle: the reverse proxies' tokens aren't in their logs"):
            def interrupted() -> bool:
                conn = ask(scripts[portal])
                conn.recv(100)
                # RST instead of a regular end
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                conn.close()
                return "aborting with incomplete response" in dc.logs("caddy-portal")

            wait_until(interrupted, "Caddy to log an interrupted request", timeout=30, interval=0.5)
            for service in ("caddy-portal", "caddy-admin", "gateway"):
                token = dc("exec", "-T", service, "cat", "/run/secrets/proxy/proxy_auth_token").stdout.strip()
                check(len(token) > 20 and token not in dc.logs(service), f"{service}: its token is in the log")

        with step("bundle: the panel is apart from the extranet"):
            # nothing of the panel's on the extranet, whoever asks
            for path in ("/api/admins", "/api/x509/certs", "/openapi.json", "/public/docs", "/public/docs/swagger-ui.css",
                         "/acme/acme/directory", "/internal/gateway/authorize?hostname=x", "/api/me/../admins", "/api/me/",
                         "/public/api/../../api/admins", "/public/api/%2e%2e/%2e%2e/api/admins", "//api/admins",
                         scripts[panel]):
                status, content, _ = portal.request("GET", path, cert=adm)
                check(status in (400, 403, 404) or b'<div id="root">' in content, f"extranet, {path}: {status} {content[:200]!r}")
            check(portal.json("GET", "/api/me", cert=adm)["panel_url"] == panel.base, "the panel's address for an administrator")
            # and at the panel's address only a page for those without a certificate
            for path in ("/", "/api/me", "/api/admins", "/openapi.json", "/public/docs", "/public/healthz", "/public/api/roots.pem",
                         "/access", scripts[panel]):
                status, content, _ = panel.request("GET", path)
                check(status == 401 and f"{https.base}/access".encode() in content and b"<script" not in content,
                      f"panel without a certificate, {path}: {status} {content[:200]!r}")

        with step("bundle: the DMZ is the only way from the extranet to the webapp"):
            def reaches(service: str, host: str, port: int) -> bool:
                return dc("exec", "-T", service, "nc", "-z", "-w", "3", host, str(port), check_rc=False).returncode == 0

            proxies = ("caddy-portal", "gateway", "caddy-http")
            networks = json.loads(run(["docker", "inspect", dc("ps", "-q", "webapp").stdout.strip()]).stdout)[0]["NetworkSettings"]["Networks"]
            # the webapp also by its addresses
            targets = [("dmz", 8080), ("webapp", 8080), ("frontend", 8080), ("ca", 9000), ("db", 5432), ("caddy-admin", 443), ("acme", 8080),
                       *((n["IPAddress"], 8080) for n in networks.values())]
            attempts = [(proxy, *target) for proxy in proxies for target in targets]
            # at the same time: each one that fails takes seconds
            with ThreadPoolExecutor(len(attempts)) as pool:
                reached = [a for a, ok in zip(attempts, pool.map(lambda a: reaches(*a), attempts)) if ok]
            check(reached == [(proxy, "dmz", 8080) for proxy in proxies], f"connections from the extranet: {reached}")

            # nor does the intranet's side reach more than it needs
            attempts = [(name, *target) for name in ("caddy-admin", "frontend")
                        for target in (("webapp", 8080), ("frontend", 8080), ("acme", 8080), ("ca", 9000), ("db", 5432), ("dmz", 8080))]
            with ThreadPoolExecutor(len(attempts)) as pool:
                reached = [a for a, ok in zip(attempts, pool.map(lambda a: reaches(*a), attempts)) if ok]
            check(reached == [("caddy-admin", "webapp", 8080), ("caddy-admin", "frontend", 8080), ("caddy-admin", "acme", 8080),
                              ("frontend", "webapp", 8080), ("frontend", "frontend", 8080), ("frontend", "acme", 8080)], f"connections of the panel: {reached}")

            for container in json.loads(run(["docker", "inspect", *dc("ps", "-a", "-q").stdout.split()]).stdout):
                name, host = container["Config"]["Labels"]["com.docker.compose.service"], container["HostConfig"]
                check(host["CapDrop"] == ["ALL"] and "no-new-privileges:true" in host["SecurityOpt"], f"privileges of {name}: {host}")
                check(host["ReadonlyRootfs"] == (name in ("secrets", "ca", "bootstrap", "webapp", "frontend", "dmz", "acme")), f"{name}: read-only")

            for proxy, other in zip(proxies, ("gateway", "portal")):
                files = dc("exec", "-T", proxy, "find", "/run/tinypki", "/run/secrets").stdout
                check("admin" not in files and f"tinypki/{other}" not in files and files.count("token") == 1, f"files of {proxy}: {files}")
                check(("server.pem" in files) == (proxy == "caddy-portal"), f"the portal's key: {files}")
            check("No such file" in dc("exec", "-T", "caddy-http", "ls", "/run/tinypki", "/run/secrets", check_rc=False).stderr, "no secrets")

            # the same endpoints, parameters and fields in both, apart from what the DMZ leaves out on purpose
            described = json.loads(dc("exec", "-T", "dmz", "/dmz", "endpoints").stdout)
            spec = panel.json("GET", "/openapi.json", cert=adm)

            def fields(operation: dict) -> list[str]:
                if "requestBody" not in operation:
                    return []
                schema = operation["requestBody"]["content"]["application/json"]["schema"]
                return sorted(spec["components"]["schemas"][schema["$ref"].rsplit("/", 1)[1]]["properties"])

            expected = [{"method": method.upper(), "path": path, "query": sorted(p["name"] for p in o.get("parameters", []) if p["in"] == "query"),
                         "body": fields(o)}
                        for path, operations in spec["paths"].items() if path.startswith("/public/") or path == "/api/me"
                        for method, o in operations.items()]
            by_path = lambda e: (e["path"], e["method"])  # noqa: E731
            check(sorted(described, key=by_path) == sorted(expected, key=by_path), f"the DMZ: {described}\nthe webapp: {expected}")

            # what isn't as it should be never gets to the webapp
            for method, path, status, kw in (("PUT", "/public/healthz", 405, {}), ("POST", "/public/api/redeem/init", 415, {}),
                                             ("POST", "/public/api/redeem/init", 422, {"body": {"redeem_code": ["x"]}}),
                                             ("POST", "/public/api/redeem/init", 403, {"body": {}, "headers": {"Sec-Fetch-Site": "cross-site"}}),
                                             ("GET", "/public/api/redeem/sign-in?provider=a&provider=b", 422, {})):
                got = portal.request(method, path, **kw)[0]
                check(got == status, f"{method} {path}: {got}")
            # the header that the reverse proxies authenticate themselves with can't come from outside
            for value in ("x", "wrong MIIB"):
                check(portal.request("GET", "/api/me", headers={"X-TinyPKI-Proxy": value})[0] == 401, "a header from outside")

            # without any services published, there is nothing to see at their port
            services = Http(f"https://{HOST}:{SERVICES_PORT}", None)
            for name in (HOST, ADMIN_HOST, "anything.test"):
                check(no_answer(services, hostname=name), f"{name} at the services' port")
            check_gateway(dc)
            # plain HTTP has the CRL, and otherwise answers the same for every hostname and path; nobody waits for a public CA here
            for headers in ({}, {"X-TinyPKI-Proxy": "from outside"}):
                status, content, received = http.request("GET", "/public/api/crl", headers={"Host": HOST, **headers})
                check(status == 200 and received["Content-Type"] == "application/pkix-crl"
                      and content == https.request("GET", "/public/api/crl")[1], f"the CRL over plain HTTP: {status} {content[:200]!r}")
            for name in (HOST, ADMIN_HOST, "anything.test"):
                for path in ("/", "/a%2F..//b?c=%20d", "/public/api/crl/", "/public/api/roots.pem", "/.well-known/acme-challenge/x"):
                    check(redirected(http, path, SERVICES_PORT, name), f"plain HTTP: {name}, {path}")
            for name in (ADMIN_HOST, "anything.test"):
                check(redirected(http, "/public/api/crl", SERVICES_PORT, name), f"the CRL at {name}")
            for proxy in ("caddy-portal", "gateway"):
                check("acme" not in dc("exec", "-T", proxy, "cat", "/config/caddy/autosave.json").stdout, f"{proxy} knows a public CA")

        with step("bundle: the webapp only believes the reverse proxy"):
            token, portal_token = (dc("exec", "-T", "webapp", "python", "-m", "app.cli", "proxy-token", *option).stdout.strip()
                                   for option in ((), ("--extranet",)))
            stored = {name: dc("exec", "-T", name, "cat", "/run/secrets/proxy/proxy_auth_token").stdout.strip()
                      for name in ("caddy-admin", "caddy-portal", "gateway")}
            extranet_token = dc("exec", "-T", "webapp", "python", "-c", "from app.config import DMZ_AUTH_TOKEN as t; print(t)").stdout.strip()
            check((stored["caddy-admin"], stored["caddy-portal"]) == (token, portal_token)
                  and len({*stored.values(), extranet_token}) == 4, "a token for each")
            pem = "".join(open(adm[0]).read().partition("-----END CERTIFICATE-----")[:2])
            der = base64.b64encode(ssl.PEM_cert_to_DER_cert(pem)).decode()
            probe = ("import http.client, json, sys\n"
                     "for host, headers, path in json.loads(sys.argv[1]):\n"
                     "    c = http.client.HTTPConnection('127.0.0.1', 8080)\n"
                     "    c.putrequest('GET', path, skip_host=True)\n"
                     "    c.putheader('Host', host)\n"
                     "    for k, v in headers.items(): c.putheader(k, v)\n"
                     "    c.endheaders()\n"
                     "    r = c.getresponse()\n"
                     "    print(r.status, json.loads(r.read())['error']['code'] if r.status != 200 else 'OK')\n")
            cases = [
                # a Host header that makes the URL look like a public one
                ("x/public/", {}, "401 PROXY_AUTH_INVALID"),
                (HOST, {}, "401 PROXY_AUTH_INVALID"),
                (HOST, {"X-TinyPKI-Proxy": f"wrong {der}"}, "401 PROXY_AUTH_INVALID"),
                # a certificate from anywhere but the proxy's own header
                (HOST, {"X-Proxy-Auth": token, "X-Client-Cert": der}, "401 PROXY_AUTH_INVALID"),
                (HOST, {"X-TinyPKI-Proxy": token, "X-Client-Cert": der}, "401 AUTH_NO_CLIENT_CERT"),
                (HOST, {"X-TinyPKI-Proxy": f"{token} {der}"}, "200 OK"),
                # somebody who took over the DMZ, and sends an administrator's certificate, which is public
                (HOST, {"X-TinyPKI-Proxy": f"{extranet_token} {der}"}, "403 NOT_ON_EXTRANET"),
                # the tokens of the reverse proxies in front of it are good for nothing here
                (HOST, {"X-TinyPKI-Proxy": f"{portal_token} {der}"}, "401 PROXY_AUTH_INVALID"),
                (HOST, {"X-TinyPKI-Proxy": f"{stored['gateway']} {der}"}, "401 PROXY_AUTH_INVALID"),
            ]
            stolen = {"X-TinyPKI-Proxy": f"{extranet_token} {der}"}
            cases = [(host, headers, "/api/admins", expected) for host, headers, expected in cases] + [
                (HOST, stolen, path, "403 NOT_ON_EXTRANET") for path in ("/openapi.json", "/public/docs", "/public/x", "/api/me/")
            ] + [(HOST, stolen, "/api/me", "200 OK"),
                 # which only the extranet asks about
                 (HOST, {"X-TinyPKI-Proxy": f"{token} {der}"}, "/internal/gateway/authorize?hostname=x", "401 PROXY_AUTH_INVALID")]
            out = dc("exec", "-T", "webapp", "python3", "-c", probe,
                     json.dumps([c[:3] for c in cases])).stdout.strip().splitlines()
            check(out == [c[3] for c in cases], f"direct requests to the webapp: {out}")
            # the backend itself has no pages
            probe = ("import urllib.request, urllib.error\n"
                     "for p in ('/public/ui/redeem', '/public/static/css/dashboard.css'):\n"
                     "    try: print(urllib.request.urlopen('http://127.0.0.1:8080' + p).status)\n"
                     "    except urllib.error.HTTPError as e: print(e.code)")
            out = dc("exec", "-T", "webapp", "python3", "-c", probe).stdout.split()
            check(out == ["404", "404"], f"GUI endpoints in the backend: {out}")

        with step("bundle: API used by the frontend"):
            me = https.json("GET", "/api/me", cert=adm)
            check(me["identity"] == "tinyadmin" and me["serial_no"] == serial_of(adm[0]) and not me["is_debug"], f"{me}")
            with open(os.path.join(ROOT, "webapp", "pyproject.toml")) as f:
                check(f'\nversion = "{me["version"]}"\n' in f.read(), f"the version shown in the panel: {me['version']}")
            check(me["disabled_features"] == ["OAUTH2", "OIDC"], f"signing in with identity providers is off by default: {me}")
            for path in ("sign-in", "callback"):
                status, content, _ = portal.request("GET", f"/public/api/redeem/{path}")
                check(status == 403 and b"FEATURE_DISABLED" in content, f"{path} by default: {status} {content[:200]!r}")
            check(https.json("GET", "/api/index/status", cert=adm)["failed_rows"] == 0, "index status")
            cert = https.json("GET", f"/api/x509/certs/{serial_of(adm[0])}", cert=adm)
            check(cert["subject_name"] == "CN=tinyadmin" and cert["revocation"] is None, f"certificate: {cert}")
            https.json("GET", "/api/x509/certs/1", cert=adm, expect=404)

            def squeeze(value: str) -> str:
                return re.sub(r"\s", "", value).lower()

            # everything openssl shows; it doesn't know Step CA's extension
            details, text = cert["details"], squeeze(openssl("x509", "-in", adm[0], "-noout", "-text"))
            shown = [details["serial_hex"], details["signature"], details["signature_algorithm"]["name"],
                     *(p["value"] for p in details["public_key"]["parameters"])]
            names = [e["name"] for e in details["extensions"]]
            check("X509v3 Key Usage" in names and "Step CA Provisioner" in names, f"extensions: {names}")
            for extension in details["extensions"]:
                shown += [extension["oid"]] if extension["name"] == "Step CA Provisioner" \
                    else [extension["name"], *extension["value"]]
            missing = [value for value in shown if squeeze(value) not in text]
            check(not missing, f"not in the output of openssl: {missing}")

            out = dc("exec", "-T", "webapp", "python3", "-", check_rc=False,
                     input=open(os.path.join(ROOT, "tests", "e2e", "openapi_examples.py")).read())
            check(out.returncode == 0, f"examples in the API documentation: {out.stdout}{out.stderr}")
            empty = https.json("GET", "/api/x509/certs?search=no-such-certificate", cert=adm)
            check(empty["result"]["count"] == 0 and empty["pages"]["cursor"] is None, f"empty search: {empty}")

            provisioners = https.json("GET", "/api/provisioners", cert=adm)["provisioners"]
            check([(p["name"], p["is_default"]) for p in provisioners] == [("tinypki", True)], f"{provisioners}")
            check(set(provisioners[0]) == {"name", "is_default", "allows_sign_in", "registered_at"}, "keys must not be exposed")
            https.json("POST", "/api/provisioners", cert=adm, expect=400, body={"name": "admin", "password": "wrong"})
            ca_password = dc("exec", "-T", "ca", "cat", "/run/secrets/ca/password").stdout.strip()
            admin_jwk = {"name": "admin", "password": ca_password}
            https.json("POST", "/api/provisioners", cert=adm, expect=201, body=admin_jwk)
            https.json("POST", "/api/provisioners", cert=adm, expect=409, body=admin_jwk)
            https.json("DELETE", "/api/provisioners/admin", cert=adm, expect=204)
            # without the default provisioner, another one becomes the default: revoking needs one
            https.json("POST", "/api/provisioners", cert=adm, expect=201, body={**admin_jwk, "make_default": True})
            defaults = {p["name"]: p["is_default"] for p in https.json("GET", "/api/provisioners", cert=adm)["provisioners"]}
            check(defaults == {"admin": True, "tinypki": False}, f"new default: {defaults}")
            https.json("DELETE", "/api/provisioners/admin", cert=adm, expect=204)
            defaults = {p["name"]: p["is_default"] for p in https.json("GET", "/api/provisioners", cert=adm)["provisioners"]}
            check(defaults == {"tinypki": True}, f"default after removing the default one: {defaults}")
            # nobody could sign in any more
            https.json("DELETE", "/api/provisioners/tinypki", cert=adm, expect=409)

            algorithms = https.json("GET", "/api/key-algorithms", cert=adm)["key_algorithms"]
            check(len(algorithms) == len(set(algorithms)) and "Ed25519" in algorithms, f"{algorithms}")
            check(algorithms[0] == "ECDSA/P-384/SHA-384", f"default algorithm: {algorithms}")
            blueprints = https.json("GET", "/api/blueprints", cert=adm)["blueprints"]
            check([(b["name"], b["grants_role"], b["key_algorithm"], b["not_after"]) for b in blueprints]
                  == [("admin", "ADMIN", algorithms[0], "1y")], f"bootstrap's blueprint: {blueprints}")
            own = https.json("GET", "/api/step-ca/provisioners/tinypki", cert=adm)
            check(own["max_duration"] == "17520h", f"longest validity: {own['max_duration']}")
            users = https.json("POST", "/api/blueprints", cert=adm, expect=201, body={
                "name": "users", "provisioner_name": "tinypki", "subject_mode": "DEFAULT", "not_after": "1y"})
            check(users["grants_role"] is None and not users["available_to_operators"] and users["key_algorithm"] == algorithms[0], f"defaults: {users}")
            settings = {"provisioner_name": "tinypki", "not_before": "-1m", "not_after": "30d",
                        "invitation_validity": "3d", "key_algorithm": "ECDSA/P-256/SHA-256",
                        "keygen_flow": "SERVER_SIDE", "subject_mode": "SIMPLE_DNS"}
            path = "/api/blueprints/web%20%2F%20test"
            https.json("POST", "/api/blueprints", cert=adm, expect=201, body={"name": "web / test", **settings})
            https.json("POST", "/api/blueprints", cert=adm, expect=409, body={"name": "web / test", **settings})
            for wrong in ({"not_before": "soon"}, {"key_algorithm": "DSA"}, {"not_after": "0d"}, {"not_after": "200y"},
                          {"not_after": "a week"}, {"not_after_days": 3}):
                https.json("PUT", path, cert=adm, expect=422, body={**settings, **wrong})
            https.json("PUT", path, cert=adm, expect=400, body={**settings, "provisioner_name": "missing"})
            updated = https.json("PUT", path, cert=adm, body={**settings, "not_after": "20d"})
            check(updated["not_after"] == "20d", f"updated blueprint: {updated}")

            inv = https.json("POST", "/api/invitations/web%20%2F%20test", cert=adm, body={
                "subject_mode": "SIMPLE_DNS", "req_simple_dns": {"name": "server.lan"},
                "invitation_validity": "90m"})
            left = datetime.fromisoformat(inv["expires_at"]).replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)
            check(timedelta(minutes=85) < left <= timedelta(minutes=90), f"invitation validity: {inv}")
            init = https.json("POST", "/public/api/redeem/init", body={"redeem_code": inv["redeem_code"]})
            check(init["requirements"]["not_after"] == "20d" and init["pkcs12_password"], f"{init}")
            bundle = https.json("POST", "/public/api/redeem/server-side", body={"token": init["token"]})
            check(bool(bundle["pkcs12B64"]), "server-side PKCS#12")
            https.json("DELETE", path, cert=adm, expect=400)  # used by an invitation
            # never a Common Name alone, of which Step CA would make an alternative name; and the longest one
            https.json("POST", "/api/blueprints", cert=adm, expect=201, body={"name": "names", **settings, "subject_mode": "DEFAULT"})
            for cn in ("żółw", "only a name", "ceo@example.com"):
                https.json("POST", "/api/invitations/names", cert=adm, expect=422, body={
                    "subject_mode": "DEFAULT", "req_default": {"subject_common_name": cn, "subject_alt_names": []}})
            for cn, sans in (("a name", ["dns:" + ".".join(["a" * 63] * 3 + ["b" * 61])]), ("ż" * 32, ["dns:long.lan"])):
                inv = https.json("POST", "/api/invitations/names", cert=adm, body={
                    "subject_mode": "DEFAULT", "req_default": {"subject_common_name": cn, "subject_alt_names": sans}})
                init = https.json("POST", "/public/api/redeem/init", body={"redeem_code": inv["redeem_code"]})
                check(bool(https.json("POST", "/public/api/redeem/server-side", body={"token": init["token"]})["pkcs12B64"]), cn)
                found = https.json("GET", f"/api/x509/certs?{urllib.parse.urlencode({'search': cn})}", cert=adm)["result"]["data"]
                check([(c["subject_name"], c["subject_alt_names"]) for c in found] == [(f"CN={cn}", sans)], f"{cn}: {found}")
            # hours, and what the provisioner or the API don't accept: too short, administrators by invitation
            two_hours = {"subject_mode": "DEFAULT", "not_after": "2h",
                         "req_default": {"subject_common_name": "hours", "subject_alt_names": ["dns:hours.lan"]}}
            for wrong, expect in (({"not_after": "1m"}, 400), ({"not_after": "731d"}, 400), ({"grants_role": "ADMIN"}, 422)):
                https.json("POST", "/api/invitations/users", cert=adm, expect=expect, body={**two_hours, **wrong})
            inv = https.json("POST", "/api/invitations/users", cert=adm, body=two_hours)
            hours = redeem_client_side(https, workdir, inv["redeem_code"], "hours", "/CN=hours", "DNS:hours.lan")
            cert = https.json("GET", f"/api/x509/certs/{serial_of(hours[0])}", cert=adm)
            valid = datetime.fromisoformat(cert["time_not_after"]) - datetime.fromisoformat(cert["time_not_before"])
            check(timedelta(hours=2) <= valid <= timedelta(hours=2, minutes=2), f"validity in hours: {valid}")
            # the provisioner's longest validity can be used in full, however much certificates are backdated
            https.json("POST", "/api/blueprints", cert=adm, expect=201, body={
                "name": "longest", "provisioner_name": "tinypki", "subject_mode": "DEFAULT", "not_before": "-1h"})
            for blueprint in ("users", "longest"):
                inv = https.json("POST", f"/api/invitations/{blueprint}", cert=adm, body={**two_hours, "not_after": "2y"})
                redeem_client_side(https, workdir, inv["redeem_code"], "longest", "/CN=hours", "DNS:hours.lan")
            https.json("POST", "/api/invitations/users", cert=adm, expect=422, body={
                "subject_mode": "DEFAULT",
                "req_default": {"subject_common_name": "x", "subject_alt_names": ["dns:not a name"]}})
            for wrong in ("not a name", "user@example.com", "10.0.0.1/8 "):
                https.json("POST", "/api/invitations/web%20%2F%20test", cert=adm, expect=422, body={
                    "subject_mode": "SIMPLE_DNS", "req_simple_dns": {"name": wrong}})
            for cn, sans, expect in (("x", ["email:zażółć@example.com"], 422), ("x", ["dns:" + ".".join(["a" * 63] * 4)], 422), ("x" * 65, ["dns:x.lan"], 400), ("ż" * 33, ["dns:x.lan"], 400)):
                https.json("POST", "/api/invitations/users", cert=adm, expect=expect, body={
                    "subject_mode": "DEFAULT", "req_default": {"subject_common_name": cn, "subject_alt_names": sans}})
            # the same name twice counts once; an administrator's identity may be longer than a Common Name
            long_name = "a" * 60 + "@example.com"
            inv = https.json("POST", "/api/invitations/admin", cert=adm, body={
                "subject_mode": "DEFAULT",
                "req_default": {"subject_common_name": "", "subject_alt_names": [f"email:{long_name}"] * 2}})
            check(inv["subject_alt_names"] == [f"email:{long_name}"], f"repeated SAN: {inv}")
            https.json("DELETE", f"/api/invitations/{inv['id']}", cert=adm, expect=204)
            for wrong in ("zażółć-aaaa-aaaa-aaaa-aaaa", "AAAA-AAAA-AAAA-AAAA"):
                https.json("POST", "/public/api/redeem/init", expect=422, body={"redeem_code": wrong})

            https.json("POST", "/api/blueprints", cert=adm, expect=201, body={"name": "unused", **settings})
            https.json("DELETE", "/api/blueprints/unused", cert=adm, expect=204)

        with step("bundle: Step CA's provisioners are managed"):
            def ca(method: str, path: str = "", expect: int = 200, **body):
                return https.json(method, f"/api/step-ca{path}", cert=adm, expect=expect, **({"body": body} if body else {}))

            status = ca("GET")
            check(status["managed"] and not status["ssh_enabled"], f"Step CA: {status}")
            check(https.request("GET", "/api/step-ca")[0] == 401, "no certificate must be rejected")

            acme = {"challenges": ["DNS_01"], "caa_identities": ["ca.lan"], "website": "https://ca.lan"}
            path = "/provisioners/My%20ACME%20%401"
            ca("POST", "/provisioners", 201, name="My ACME @1", type="ACME", acme=acme)
            ca("POST", "/provisioners", 400, name="My ACME @1", type="ACME", acme=acme)
            ca("PUT", path, 422, name="My ACME @1", acme=acme, claims={"x509": {"min": "2h", "max": "1h"}})
            ca("PUT", path, 422, name="My ACME @1", acme=acme, claims={"x509": {"min": "-5m"}})
            ca("PUT", path, 400, name="My ACME @1", acme=acme, x509_template={"template": "{{ wrong"})
            renamed = ca("PUT", path, name="acme2", acme={**acme, "force_cn": True}, claims={"x509": {"max": "48h"}})
            check(renamed["acme"]["force_cn"] and renamed["acme"]["challenges"] == ["DNS_01"]
                  and renamed["max_duration"] == "48h", f"ACME provisioner: {renamed}")
            # Step CA would accept these, and couldn't issue certificates with the default validity
            for claims in ({"default": "48h"}, {"default": "1m"}):
                error = ca("PUT", "/provisioners/acme2", 422, name="acme2", acme=acme, claims={"x509": claims})
                check("Set the" in error["detail"][0]["msg"], f"{claims}: {error}")
            days = ca("PUT", "/provisioners/acme2", name="acme2", acme=acme, claims={"x509": {"default": "30d", "max": "1y"}})
            check(days["claims"]["x509"] == {"min": None, "default": "720h", "max": "8760h"}, f"days and years: {days}")
            ca("GET", path, 404)
            ca("DELETE", "/provisioners/acme2", 204)

            password = "e2e-password"
            ca("POST", "/provisioners", 400, name="devices", type="JWK", key={"mode": "generate"})
            jwk = ca("POST", "/provisioners", 201, name="devices", type="JWK", register_in_tinypki=True,
                     key={"mode": "generate", "password": password}, claims={"x509": {"max": "720h"}})
            check(jwk["registered"] and jwk["jwk"]["has_encrypted_key"], f"JWK provisioner: {jwk}")
            check(jwk["jwk"]["algorithm"] == "EC P-384", f"default algorithm: {jwk['jwk']}")
            admin_key = ca("GET", "/provisioners/admin")["jwk"]
            check(admin_key["algorithm"] == "EC P-384" and admin_key["has_encrypted_key"], f"rotated key: {admin_key}")
            # Step CLI has to be able to decrypt the published key
            issue = ("umask 077; printf %s \"$1\" > /tmp/e2e-pw; step ca certificate x.lan /tmp/x.crt /tmp/x.key --force "
                     "--provisioner devices --provisioner-password-file /tmp/e2e-pw --not-after 1h "
                     "--ca-url https://localhost:9000 --root /home/step/certs/root_ca.crt")
            dc("exec", "-T", "ca", "sh", "-c", issue, "sh", password)
            check(dc("exec", "-T", "ca", "sh", "-c", issue, "sh", "wrong", check_rc=False).returncode != 0, "wrong password")

            path = "/provisioners/devices"
            secret = ca("POST", f"{path}/webhooks", 201, name="hook", url="https://hook.invalid/{{ .Token.sub }}",
                        kind="ENRICHING", auth={"type": "bearer", "token": "e2e-token"})["secret"]
            check(dc("exec", "-T", "ca", "sh", "-c", issue, "sh", password, check_rc=False).returncode != 0,
                  "an unreachable webhook must prevent issuance")
            # neither changing the webhook nor the provisioner loses secrets, and they aren't exposed
            ca("PUT", f"{path}/webhooks/hook", 204, url="https://hook.invalid/2", kind="AUTHORIZING")
            jwk = ca("PUT", path, name="devices", key={"mode": "generate", "password": password})
            check(jwk["webhooks"] == [{"name": "hook", "url": "https://hook.invalid/2", "kind": "AUTHORIZING",
                                       "cert_type": "ALL", "disable_tls_client_auth": False, "auth": "bearer",
                                       "username": None}], f"webhooks: {jwk['webhooks']}")
            check(secret not in json.dumps(jwk) and "e2e-token" not in json.dumps(jwk), "secrets must not be exposed")
            ca("DELETE", f"{path}/webhooks/hook", 204)
            dc("exec", "-T", "ca", "sh", "-c", issue, "sh", password)

            ca("PUT", path, 409, name="renamed")  # registered in TinyPKI
            ca("DELETE", path, 409)
            https.json("DELETE", "/api/provisioners/devices", cert=adm, expect=204)
            ca("DELETE", path, 204)

        with step("bundle: changes that would lock TinyPKI out of Step CA are reverted"):
            own = ca("GET", "/provisioners/tinypki")
            keep = {k: own[k] for k in ("name", "claims", "x509_template")}
            ca("PUT", "/provisioners/tinypki", **keep)
            ca("PUT", "/provisioners/tinypki", 400, **{**keep, "claims": {"x509": {"default": "1h", "max": "1h"}}})
            check(ca("GET", "/provisioners/tinypki") == own, "TinyPKI's provisioner must be unchanged")
            ca("DELETE", "/provisioners/tinypki", 409)
            ca("DELETE", "/provisioners/admin", 409)
            ca("PUT", "/provisioners/admin", 409, name="admin", key={"mode": "generate", "password": password})

        with step("bundle: simple certificate settings and templates written by hand"):
            crl_url = f"http://{HOST}/public/api/crl"
            crl = ca("GET", "/crl")
            check(crl == {"available": True, "url": crl_url, "idp_urls": [crl_url]}, f"CRL: {crl}")
            default = {"usages": ["server", "client"], "organization": None, "organizational_unit": None, "country": None,
                       "crl_url": None}
            own = ca("GET", "/provisioners/tinypki")
            check(own["x509_simple"] == {**default, "crl_url": crl_url}, f"bootstrap's template: {own}")
            check(own["required_usages"] == ["server", "client"], f"required usages: {own}")

            # TinyPKI needs its own provisioner for signing in; other parts of the CSR's subject give way to fixed ones
            own_path, keep = "/provisioners/tinypki", {"name": "tinypki", "claims": own["claims"]}
            ca("PUT", own_path, 409, **keep, x509_simple={"usages": ["server"]})
            ca("PUT", own_path, **keep, x509_simple={"crl_url": crl_url, "organization": "Fixed"})
            code = https.json("POST", "/api/invitations/users", cert=adm, body={
                "subject_mode": "DEFAULT", "invitation_validity": "1d",
                "req_default": {"subject_common_name": "fixed-name", "subject_alt_names": ["dns:fixed.e2e.lan"]},
            })["redeem_code"]
            # whoever redeems an invitation doesn't choose anything in the subject: such a CSR is refused
            _, csr = new_csr(workdir, "greedy", "/CN=fixed-name/O=Mine/L=Here", "DNS:fixed.e2e.lan")
            init = https.json("POST", "/public/api/redeem/init", body={"redeem_code": code})
            https.json("POST", "/public/api/redeem/client-side", expect=400,
                       body={"token": init["token"], "csr": open(csr).read()})
            https.json("POST", "/public/api/redeem/client-side", expect=400,
                       body={"token": init["token"], "csr": "not a CSR"})
            # x400Address and ediPartyName, which cryptography can't read
            for tag in ("A3", "A5"):
                _, csr = new_csr(workdir, "odd", "/CN=fixed-name", f"DER:30:02:{tag}:00")
                https.json("POST", "/public/api/redeem/client-side", expect=400,
                           body={"token": init["token"], "csr": open(csr).read()})
            # ...and the invitation can still be redeemed with a proper one
            fixed = redeem_client_side(https, workdir, code, "fixed", "/CN=fixed-name", "DNS:fixed.e2e.lan")
            subject = openssl("x509", "-in", fixed[0], "-noout", "-subject", "-nameopt", "RFC2253").strip()
            check(subject == "subject=CN=fixed-name,O=Fixed", f"fixed subject: {subject}")
            restored = ca("PUT", own_path, **keep, x509_simple={"crl_url": crl_url})
            check(restored["x509_template"] == own["x509_template"], "TinyPKI's template must be restored")

            path = "/provisioners/templates"
            new = ca("POST", "/provisioners", 201, name="templates", type="JWK", key={"mode": "generate", "password": password})
            check(new["x509_template"] is None and new["x509_simple"] == default, f"new provisioner: {new}")
            ca("PUT", path, 422, name="templates", x509_simple={"crl_url": 'http://a/{{ "x" }}'})
            ca("PUT", path, 422, name="templates", x509_simple={"organization": '{{ "x" }}'})
            ca("PUT", path, 422, name="templates", x509_simple={"usages": []})
            settings = {"usages": ["client"], "organization": 'Żółw "A" \\ <&>', "organizational_unit": "IT, \"country\": \"X\"",
                        "country": "pl", "crl_url": crl_url}
            simple = ca("PUT", path, name="templates", x509_simple=settings, revision=new["revision"])
            check(simple["x509_simple"] == {**settings, "country": "PL"}, f"simple settings: {simple}")
            ca("PUT", path, 409, name="templates", x509_simple={"crl_url": None}, revision=new["revision"])  # outdated
            dc("exec", "-T", "ca", "sh", "-c", issue.replace("--provisioner devices", "--provisioner templates"), "sh", password)
            text = dc("exec", "-T", "ca", "step", "certificate", "inspect", "/tmp/x.crt").stdout
            check(crl_url in text and "Client Authentication" in text and "Server Authentication" not in text
                  and "CN=x.lan" in text and "C=PL" in text and "Żółw" in text, f"certificate: {text}")

            # Step CA's default template is the one shown as a start for writing another
            base = new["x509_base_template"]
            same = ca("PUT", path, name="templates", x509_template={"template": base})
            check(same["x509_template"] is None and same["x509_simple"] == default, f"default template: {same}")

            # changed with another tool: not simple any more, and not overwritten by simple settings
            step_ca = ("umask 077; step ca certificate step /tmp/s.crt /tmp/s.key --force --provisioner admin "
                         "--provisioner-password-file /run/secrets/ca/password --not-after 10m "
                         "--ca-url https://localhost:9000 --root /home/step/certs/root_ca.crt && "
                         "printf %s \"$1\" > /tmp/t.tpl && step ca provisioner update templates --x509-template /tmp/t.tpl "
                         "--admin-cert /tmp/s.crt --admin-key /tmp/s.key "
                         "--ca-url https://localhost:9000 --root /home/step/certs/root_ca.crt")
            before = same["revision"]
            dc("exec", "-T", "ca", "sh", "-c", step_ca, "sh", base.replace('"serverAuth"', '"codeSigning"'))
            changed = ca("GET", path)
            check(changed["x509_simple"] is None and changed["revision"] != before, f"changed by Step CLI: {changed}")
            check('"codeSigning"' in changed["x509_template"]["template"], f"template: {changed}")
            ca("PUT", path, 409, name="templates", x509_simple={"crl_url": crl_url})
            ca("PUT", path, 409, name="templates", x509_template=None, revision=before)
            check(ca("GET", path) == changed, "the template must be unchanged")
            ca("DELETE", path, 204)

        with step("bundle: name policy and Step CA's administrators"):
            required = [n["name"] for n in ca("GET", "/policy")["required_names"]]
            check(set(required) == {"step", "tinypki-admin", HOST, ADMIN_HOST}, f"required names: {required}")
            ca("PUT", "/policy", 400, x509={"allow": {"dns": ["*.lan"]}})  # locks out Step CA's administrators
            ca("PUT", "/policy", 400, x509={"deny": {"common_names": ["tinypki-admin"]}})  # Step CA doesn't notice
            check(ca("GET", "/policy")["policy"] is None, "the policy must be reverted")
            policy = ca("PUT", "/policy", x509={"allow": {"dns": ["*.lan", *required]}, "allow_wildcard_names": True})
            check(policy["policy"]["x509"]["allow"]["dns"] == ["*.lan", *required]
                  and policy["policy"]["x509"]["allow_wildcard_names"], f"policy: {policy}")
            sign = ("step ca certificate \"$1\" /tmp/x.crt /tmp/x.key --force --provisioner admin "
                    "--provisioner-password-file /run/secrets/ca/password --not-after 1h "
                    "--ca-url https://localhost:9000 --root /home/step/certs/root_ca.crt")
            dc("exec", "-T", "ca", "sh", "-c", sign, "sh", "a.lan")
            check(dc("exec", "-T", "ca", "sh", "-c", sign, "sh", "a.example", check_rc=False).returncode != 0,
                  "names outside the policy must be refused")
            ca("DELETE", "/policy", 204)
            dc("exec", "-T", "ca", "sh", "-c", sign, "sh", "a.example")

            login = {"subject": "step", "provisioner": "admin", "password": ca_password}

            def step_admins() -> dict:
                return {a["subject"]: a for a in ca("GET", "/admins")["admins"]}

            new = {"subject": "carol", "provisioner": "admin"}
            ca("POST", "/admins", 403, **new, login={**login, "password": "wrong"})
            ca("POST", "/admins", 201, **new, login=login)
            status, content, _ = https.request("POST", "/api/invitations/users", cert=adm, body={
                "subject_mode": "DEFAULT", "req_default": {"subject_common_name": "carol", "subject_alt_names": ["dns:other.lan"]}})
            check(status == 400, f"a new Step CA administrator's name must be reserved: {status} {content[:200]!r}")
            for type_ in ("SUPER_ADMIN", "ADMIN"):
                ca("POST", f"/admins/{step_admins()['carol']['id']}/type", 204, type=type_, login=login)
                check(step_admins()["carol"]["type"] == type_, f"carol must be {type_}")
            for subject in ("step", "tinypki-admin"):
                ca("POST", f"/admins/{step_admins()[subject]['id']}/remove", 409, login=login)
            ca("POST", f"/admins/{step_admins()['carol']['id']}/remove", 204, login=login)
            check(set(step_admins()) == {"step", "tinypki-admin"}, "administrators at the end")

            # a certificate issued before would become the administrator's, also a revoked one: Step CA doesn't check that
            admin_auth = ("--admin-cert /tmp/$1.crt --admin-key /tmp/$1.key --ca-url https://localhost:9000 "
                          "--root /home/step/certs/root_ca.crt")
            for name in ("step", "heidi"):
                dc("exec", "-T", "ca", "sh", "-c", sign.replace("/tmp/x.", "/tmp/$1."), "sh", name)
            heidi = str(int(dc("exec", "-T", "ca", "step", "certificate", "inspect", "--format", "json", "/tmp/heidi.crt")
                            .stdout.split('"serial_number": "')[1].split('"')[0]))
            wait_until(lambda: https.request("GET", f"/api/x509/certs/{heidi}", cert=adm)[0] == 200, "heidi to be indexed")
            for _ in range(2):
                error = ca("POST", "/admins", 409, subject="Heidi", provisioner="admin", login=login)["error"]
                check(error["code"] == "STEP_ADMIN_NAME_HAS_CERTIFICATES" and heidi in error["message"], f"{error}")
                https.request("POST", "/api/x509/revoke", cert=adm, body={"serial_no": heidi, "reason": "superseded"})
            check(https.json("GET", f"/api/x509/certs/{heidi}", cert=adm)["revocation"], "heidi must be revoked")
            check("heidi" not in step_admins(), "heidi must not be an administrator")
            dc("exec", "-T", "ca", "sh", "-c", f"step ca admin add heidi admin {admin_auth}", "sh", "step")
            listed = dc("exec", "-T", "ca", "sh", "-c", f"step ca admin list {admin_auth}", "sh", "heidi", check_rc=False)
            check(listed.returncode == 0 and "heidi" in listed.stdout,
                  f"Step CA refuses revoked administrators now, the check can be relaxed: {listed.stdout}{listed.stderr}")
            ca("POST", f"/admins/{step_admins()['heidi']['id']}/remove", 204, login=login)
            # the name isn't affected with another provisioner
            ca("POST", "/provisioners", 201, name="other", type="JWK", key={"mode": "generate", "password": ca_password})
            ca("POST", "/admins", 201, subject="heidi", provisioner="other", login=login)
            ca("POST", f"/admins/{step_admins()['heidi']['id']}/remove", 204, login=login)
            ca("DELETE", "/provisioners/other", 204)

            # Step CA has to start with what was stored
            dc("restart", "ca")
            wait_until(lambda: https.request("GET", "/api/step-ca/policy", cert=adm)[0] == 200, "Step CA to restart",
                       timeout=60)
            check(ca("GET", "/policy")["policy"] is None, "no policy after the restart")

        with step("bundle: a provisioner with a P-384 key"):
            keys = dc("exec", "-T", "ca", "sh", "-c",
                      "umask 077; cd /tmp && step crypto jwk create p384.pub p384.jwe --kty EC --crv P-384 --use sig --force "
                      "--password-file /run/secrets/ca/password >&2 && cat p384.pub && echo ===== && cat p384.jwe").stdout
            public, _, encrypted = keys.partition("=====")
            created = ca("POST", "/provisioners", 201, name="p384", type="JWK",
                         key={"mode": "import", "public_key": public, "encrypted_key": encrypted})
            check(created["jwk"]["algorithm"] == "EC P-384", f"P-384 provisioner: {created['jwk']}")
            p384 = {"name": "p384", "password": ca_password}

            # a Step CA super administrator signs in with it, like bootstrap does
            ca("POST", "/admins", 201, subject="erin", provisioner="p384", type="SUPER_ADMIN", login=login)
            ca("POST", "/admins", 201, subject="grace", provisioner="admin",
               login={"subject": "erin", "provisioner": "p384", "password": ca_password})
            for subject in ("grace", "erin"):
                ca("POST", f"/admins/{step_admins()[subject]['id']}/remove", 204, login=login)

            # as the default provisioner it revokes certificates
            https.json("POST", "/api/provisioners", cert=adm, expect=201, body={**p384, "make_default": True})
            https.json("POST", "/api/x509/revoke", cert=adm, body={"serial_no": serial_of(fixed[0]), "reason": "superseded"})
            https.json("DELETE", "/api/provisioners/p384", cert=adm, expect=204)

            https.json("POST", "/api/provisioners", cert=adm, expect=201, body=p384)
            https.json("POST", "/api/blueprints", cert=adm, expect=201,
                       body={
                "name": "p384", "provisioner_name": "p384", "not_after": "1d", "key_algorithm": "ECDSA/P-384/SHA-384",
                "keygen_flow": "SERVER_SIDE", "subject_mode": "SIMPLE_DNS"})
            inv = https.json("POST", "/api/invitations/p384", cert=adm, body={
                "subject_mode": "SIMPLE_DNS", "req_simple_dns": {"name": "p384.lan"}})
            init = https.json("POST", "/public/api/redeem/init", body={"redeem_code": inv["redeem_code"]})
            https.json("POST", "/public/api/redeem/server-side", body={"token": init["token"]})
            found = https.json("GET", "/api/x509/certs?search=p384.lan", cert=adm)["result"]["data"]
            check([c["provisioner_name"] for c in found] == ["p384"], f"issued through P-384: {found}")
            https.json("DELETE", "/api/provisioners/p384", cert=adm, expect=400)  # used by a blueprint

        with step("bundle: tokens that can't be read are refused"):
            csr = open(new_csr(workdir, "unused", "/CN=unused", "DNS:unused.e2e.lan")[1]).read()
            for body in ({"token": ""}, {"token": "not a token"}, {"token": "a.b.c.d.e"}):
                https.json("POST", "/public/api/redeem/server-side", body=body, expect=401)
                https.json("POST", "/public/api/redeem/client-side", body={**body, "csr": csr}, expect=401)
            logs = dc.logs("webapp")
            check("Invalid redeem token" in logs and "Traceback" not in logs, "anybody can send these, so they must not cost a traceback")
            # they are good for 15 minutes
            made = dc("exec", "-T", "webapp", "python3", "-c", """
import json, time, types
from app.internal.redeem_logic import create_api_redeem_token
now, invitation = time.time, types.SimpleNamespace(redeem_code_hash="0" * 64)
def token(age):
    time.time = lambda: now() - age
    return create_api_redeem_token(invitation, "invite-redeem-server-side", "x")
print(json.dumps([token(age) for age in (0, 14 * 60, 17 * 60, -300)]))
""").stdout
            # the first two are only of an invitation that doesn't exist
            for token, expected, too_old in zip(json.loads(made.splitlines()[-1]), (403, 403, 401, 401), (False, False, True, False)):
                answer = https.json("POST", "/public/api/redeem/server-side", body={"token": token}, expect=expected)
                check(("Too much time" in json.dumps(answer)) == too_old, f"{expected}: {answer}")

        with step("bundle: provisioners with other kinds of keys"):
            blueprint = {"key_algorithm": "ECDSA/P-256/SHA-256", "keygen_flow": "SERVER_SIDE", "subject_mode": "SIMPLE_DNS",
                         "not_after": "12h"}
            ca("POST", "/provisioners", 201, name="keys", type="JWK", key={"mode": "generate", "password": password},
               register_in_tinypki=True)
            https.json("POST", "/api/blueprints", cert=adm, expect=201,
                       body={"name": "keys", "provisioner_name": "keys", **blueprint})
            https.json("DELETE", "/api/blueprints/keys", cert=adm, expect=204)
            https.json("DELETE", "/api/provisioners/keys", cert=adm, expect=204)
            ca("PUT", "/provisioners/keys", 422, name="keys",
               key={"mode": "generate", "algorithm": "RSA 1024", "password": password})

            for algorithm in ("RSA 2048", "RSA 3072", "RSA 4096", "EC P-256", "EC P-521", "Ed25519"):
                changed = ca("PUT", "/provisioners/keys", name="keys",
                             key={"mode": "generate", "algorithm": algorithm, "password": password})
                check(changed["jwk"]["algorithm"] == algorithm, f"{algorithm}: {changed['jwk']}")
                # Step CLI uses the published key, TinyPKI its own copy: to issue, and to revoke as the default provisioner
                dc("exec", "-T", "ca", "sh", "-c", issue.replace("--provisioner devices", "--provisioner keys"), "sh", password)
                https.json("POST", "/api/provisioners", cert=adm, expect=201,
                           body={"name": "keys", "password": password, "make_default": True})
                name = algorithm.replace(" ", "").lower()
                https.json("POST", "/api/blueprints", cert=adm, expect=201,
                           body={"name": name, "provisioner_name": "keys", **blueprint})
                inv = https.json("POST", f"/api/invitations/{name}", cert=adm, body={
                    "subject_mode": "SIMPLE_DNS", "req_simple_dns": {"name": f"{name}.lan"}})
                init = https.json("POST", "/public/api/redeem/init", body={"redeem_code": inv["redeem_code"]})
                https.json("POST", "/public/api/redeem/server-side", body={"token": init["token"]})
                found = https.json("GET", f"/api/x509/certs?search={name}.lan", cert=adm)["result"]["data"]
                check([c["provisioner_name"] for c in found] == ["keys"], f"issued with {algorithm}: {found}")
                https.json("POST", "/api/x509/revoke", cert=adm, body={"serial_no": found[0]["serial_no"], "reason": "superseded"})
                # invitations keep the blueprint, and the blueprint the provisioner
                https.json("PUT", f"/api/blueprints/{name}", cert=adm, body={"provisioner_name": "tinypki", **blueprint})
                https.json("DELETE", "/api/provisioners/keys", cert=adm, expect=204)

            ca("DELETE", "/provisioners/keys", 204)

        with step("bundle: provisioners with keys that TinyPKI can't sign with are refused"):
            # Step CLI doesn't create such keys (any more), but Step CA accepts them
            weak = ("import sys\n"
                    "from jwcrypto.jwk import JWK\n"
                    "from app.stepapi.provisioner import encrypt_jwk\n"
                    "key = JWK.generate(kty='RSA', size=1024, use='sig', alg='RS256')\n"
                    "key['kid'] = key.thumbprint()\n"
                    "print(key.export_public(), '=====', encrypt_jwk(key, sys.stdin.read()))")
            keys = dc("exec", "-T", "webapp", "python3", "-c", weak, input=ca_password).stdout.strip()
            public, _, encrypted = keys.partition("=====")
            ca("POST", "/provisioners", 201, name="rsa1024", type="JWK",
               key={"mode": "import", "public_key": public, "encrypted_key": encrypted})
            error = https.json("POST", "/api/provisioners", cert=adm, expect=400, body={
                "name": "rsa1024", "password": ca_password, "make_default": True})["error"]
            check(error["code"] == "UNSUPPORTED_PROVISIONER_KEY" and "RSA 1024" in error["message"], f"{error}")
            out = dc("run", "--rm", "--no-deps", "-T", "bootstrap", "python3", "-m", "app.cli", "bootstrap", "--provisioner",
                     "rsa1024", "--provisioner-password-file", "/run/secrets/bootstrap/stepca_password", check_rc=False)
            check(out.returncode == 1 and "at least 2048 bits" in out.stderr and "Traceback" not in out.stderr,
                  f"bootstrap with a short key: {out.returncode} {out.stderr[-500:]}")
            ca("DELETE", "/provisioners/rsa1024", 204)
            defaults = [p["name"] for p in https.json("GET", "/api/provisioners", cert=adm)["provisioners"] if p["is_default"]]
            check(defaults == ["tinypki"], f"default provisioner: {defaults}")

        with step("bundle: requests from other websites are refused"):
            revoke = {"serial_no": serial_of(adm[0]), "reason": "unused"}
            for headers in ({"Sec-Fetch-Site": "cross-site"}, {"Sec-Fetch-Site": "same-site"},
                            {"Origin": "https://evil.example"}, {"Origin": https.base}):
                status, content, _ = https.request("POST", "/api/x509/revoke", cert=adm, body=revoke, headers=headers)
                check(status == 403 and b"CROSS_SITE_REQUEST" in content, f"{headers}: {status} {content[:200]!r}")
            for headers in ({"Sec-Fetch-Site": "same-origin"}, {"Origin": panel.base}):
                status, content, _ = https.request("POST", "/api/blueprints", cert=adm, body={}, headers=headers)
                check(status == 422, f"{headers}: {status} {content[:200]!r}")

        with step("bundle: certificates of the CA"):
            authorities = https.json("GET", "/api/x509/authorities", cert=adm)["authorities"]
            check([a["type"] for a in authorities] == ["ROOT", "INTERMEDIATE"], f"{authorities}")
            for authority, file in zip(authorities, ("root_ca.crt", "intermediate_ca.crt")):
                pem = dc("exec", "-T", "ca", "cat", f"/home/step/certs/{file}").stdout
                check(ssl.PEM_cert_to_DER_cert(authority["cert_pem"]) == ssl.PEM_cert_to_DER_cert(pem), f"{file}: {authority}")
                shown = openssl("x509", "-noout", "-fingerprint", "-sha256", input=pem).split("=")[1].strip()
                check(authority["fingerprint_sha256"] == shown.replace(":", "").lower(), f"{file}: {authority}")
                check("X509v3 Basic Constraints" in [e["name"] for e in authority["details"]["extensions"]], f"{authority}")

        with step("bundle: a regular user is not an administrator"):
            inv = https.json("POST", "/api/invitations/users", cert=adm, body={
                "subject_mode": "DEFAULT", "req_default": {"subject_common_name": "alice",
                                                          "subject_alt_names": ["email:alice@example.com"]}})
            alice = redeem_client_side(https, workdir, inv["redeem_code"], "alice", "/CN=alice",
                                       "email:alice@example.com")
            status, content, _ = https.request("GET", "/api/admins", cert=alice)
            check(status == 403 and b"AUTH_NOT_ADMIN" in content, f"alice: {status} {content[:200]!r}")

        with step("bundle: reserved and administrator names are refused"):
            for name in ("step", "tinypki-admin", "tinyadmin"):
                # in the Common Name too, although it gives access to nothing of TinyPKI's
                for cn, san in ((name, name), ("", name), (name, "other.lan")):
                    status, content, _ = https.request("POST", "/api/invitations/users", cert=adm, body={
                        "subject_mode": "DEFAULT",
                        "req_default": {"subject_common_name": cn, "subject_alt_names": [f"dns:{san}"]}})
                    check(status == 400, f"invitation for {cn}, {san}: expected 400, got {status} {content[:200]!r}")

        with step("bundle: revoking an administrator certificate takes effect immediately"):
            inv = https.json("POST", "/api/invitations/admin", cert=adm, body={
                "subject_mode": "DEFAULT",
                "req_default": {"subject_common_name": "tinyadmin", "subject_alt_names": ["dns:tinyadmin"]}})
            adm2 = redeem_client_side(https, workdir, inv["redeem_code"], "adm2", "/CN=tinyadmin", "DNS:tinyadmin")
            check(https.request("GET", "/api/admins", cert=adm2)[0] == 200, "second admin certificate must work")
            https.json("POST", "/api/x509/revoke", cert=adm,
                       body={"serial_no": serial_of(adm2[0]), "reason": "keyCompromise"})
            status, content, _ = https.request("GET", "/api/admins", cert=adm2)
            check(status == 401 and b"CLIENT_CERT_REVOKED" in content, f"revoked: {status} {content[:200]!r}")
            check(https.request("GET", "/api/admins", cert=adm)[0] == 200, "first admin must still work")

        with step("bundle: a revocation that can't be read counts too"):
            inv = https.json("POST", "/api/invitations/users", cert=adm, body={
                "subject_mode": "DEFAULT", "req_default": {"subject_common_name": "rita", "subject_alt_names": ["dns:rita"]}})
            rita = redeem_client_side(https, workdir, inv["redeem_code"], "rita", "/CN=rita", "DNS:rita")
            serial = serial_of(rita[0])
            check(https.request("GET", "/api/me", cert=rita)[0] == 200, "rita's certificate must work")

            def revoked_row(sql: str) -> None:
                dc("exec", "-T", "db", "psql", "-q", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "stepca", "-c", sql)

            def refusal() -> bytes:
                status, content, _ = https.request("GET", "/api/me", cert=rita)
                return content if status == 401 else b""

            # as if another version of Step CA wrote something else there
            revoked_row(f"INSERT INTO revoked_x509_certs VALUES ('{serial}', '{{\"Serial\": \"{serial}\"}}')")
            wait_until(lambda: b"CLIENT_CERT_REVOKED" in refusal(), "rita to be refused", timeout=30)
            check(https.json("GET", "/api/index/status", cert=adm)["failed_rows"] == 1, "the row must be reported")
            shown = https.json("GET", f"/api/x509/certs/{serial}", cert=adm)["revocation"]
            check(shown and "can't read" in shown["reason"], f"revocation: {shown}")
            # tried again after a restart, and still refused
            dc("restart", "webapp")
            https.wait_ready("TinyPKI after a restart")
            wait_until(lambda: b"CLIENT_CERT_REVOKED" in refusal(), "rita to be refused after a restart", timeout=30)
            # nothing is left behind once the row is gone
            revoked_row(f"DELETE FROM revoked_x509_certs WHERE nkey = '{serial}'")
            wait_until(lambda: https.request("GET", "/api/me", cert=rita)[0] == 200, "rita to be let in again", timeout=30)
            check(https.json("GET", "/api/index/status", cert=adm)["failed_rows"] == 0, "nothing must be reported any more")

        with step("bundle: administrators are their certificates' names"):
            # alice has a certificate already, which must not become an administrator's
            status, content, _ = https.request("POST", "/api/invitations/admin", cert=adm, body={
                "subject_mode": "DEFAULT",
                "req_default": {"subject_common_name": "", "subject_alt_names": ["email:alice@example.com"]}})
            check(status == 409 and b"Revoke them first" in content, f"alice as admin: {status} {content[:300]!r}")
            # the Common Name of her certificate isn't an identity
            inv = https.json("POST", "/api/invitations/admin", cert=adm, body={
                "subject_mode": "DEFAULT", "req_default": {"subject_common_name": "", "subject_alt_names": ["dns:alice"]}})
            check(https.request("GET", "/api/admins", cert=alice)[0] == 403, "alice's Common Name must not make her an administrator")
            out = dc("exec", "-T", "webapp", "python", "-m", "app.cli", "doctor", check_rc=False).stdout
            check("Name 'alice'" in out, out)
            https.json("DELETE", f"/api/invitations/{inv['id']}", cert=adm, expect=204)
            bob_invitation = {"subject_mode": "DEFAULT",
                              "req_default": {"subject_common_name": "bob", "subject_alt_names": ["dns:bob"]}}
            inv = https.json("POST", "/api/invitations/admin", cert=adm, body=bob_invitation)
            bob = redeem_client_side(https, workdir, inv["redeem_code"], "bob", "/CN=bob", "DNS:bob")
            check(https.request("GET", "/api/admins", cert=bob)[0] == 200, "bob must be an administrator")
            https.json("DELETE", "/api/admins/bob", cert=adm, expect=204)
            status, content, _ = https.request("GET", "/api/admins", cert=bob)
            check(status == 401 and b"CLIENT_CERT_REVOKED" in content, f"removed admin: {status} {content[:200]!r}")
            # inviting the name again doesn't bring the old certificate back
            pending = https.json("POST", "/api/invitations/admin", cert=adm, body=bob_invitation)
            check(https.request("GET", "/api/admins", cert=bob)[0] == 401, "bob's old certificate must stay revoked")

            def identities() -> list[str]:
                return sorted(a["identity"] for a in https.json("GET", "/api/admins", cert=adm)["admins"])

            # an identity without a valid certificate doesn't make the only working administrator removable
            check(identities() == ["bob", "tinyadmin"], f"administrators: {identities()}")
            status, content, _ = https.request("DELETE", "/api/admins/tinyadmin", cert=adm)
            check(status == 400 and b"LAST_ADMIN" in content, f"last working admin: {status} {content[:200]!r}")
            check(https.request("GET", "/api/admins", cert=adm)[0] == 200, "tinyadmin must still work")
            # deleting the invitation that nobody redeemed takes its identity with it
            https.json("DELETE", f"/api/invitations/{pending['id']}", cert=adm, expect=204)
            check(identities() == ["tinyadmin"], f"administrators after deleting the invitation: {identities()}")
            https.json("DELETE", "/api/admins/tinyadmin", cert=adm, expect=400)

            # removing an administrator takes the invitations with their name along
            old = [https.json("POST", "/api/invitations/admin", cert=adm, body=body)["redeem_code"] for body in (
                bob_invitation, {**bob_invitation, "req_default": {"subject_common_name": "bob2",
                                                                   "subject_alt_names": ["dns:bob"]}})]
            https.json("DELETE", "/api/admins/bob", cert=adm, expect=204)
            check(identities() == ["tinyadmin"], f"administrators after removing bob: {identities()}")
            pending = https.json("POST", "/api/invitations/admin", cert=adm, body=bob_invitation)
            for code in old:
                https.json("POST", "/public/api/redeem/init", body={"redeem_code": code}, expect=403)
            https.json("POST", "/public/api/redeem/init", body={"redeem_code": pending["redeem_code"]})
            https.json("DELETE", f"/api/invitations/{pending['id']}", cert=adm, expect=204)

        with step("bundle: only provisioners allowed for it sign in"):
            def allowed() -> dict:
                return {p["name"]: p["allows_sign_in"] for p in https.json("GET", "/api/provisioners", cert=adm)["provisioners"]}

            def impostor(name: str) -> tuple[str, str]:
                """An administrator's name in a certificate made with the password of the provisioner "admin"."""
                pem = dc("exec", "-T", "ca", "sh", "-c", sign + " >&2 && cat /tmp/x.crt /tmp/x.key", "sh", "tinyadmin").stdout
                path = os.path.join(workdir, f"{name}.pem")
                open(path, "w").write(pem)
                return path, path

            def me(cert) -> tuple[int, str]:
                status, content, _ = https.request("GET", "/api/admins", cert=cert)
                return status, json.loads(content).get("error", {}).get("code", "")

            def allow(name: str, value: bool, expect: int = 204):
                return https.json("PUT", f"/api/provisioners/{name}/sign-in", cert=adm, body={"allowed": value}, expect=expect)

            https.json("POST", "/api/provisioners", cert=adm, expect=201, body=admin_jwk)
            check(allowed() == {"tinypki": True, "admin": False, "p384": False}, f"allowed: {allowed()}")
            first = impostor("impostor1")
            check(me(first) == (401, "CLIENT_CERT_FOREIGN_PROVISIONER"), f"registered provisioner: {me(first)}")
            check(allow("tinypki", False, 409)["error"]["code"] == "LAST_SIGN_IN_PROVISIONER", "last one")
            p384_blueprint = {"provisioner_name": "p384", "subject_mode": "SIMPLE_DNS", "grants_role": "ADMIN"}
            error = https.json("PUT", "/api/blueprints/p384", cert=adm, expect=400, body=p384_blueprint)["error"]
            check(error["code"] == "PROVISIONER_WITHOUT_SIGN_IN", f"blueprint for administrators: {error}")
            # also when the permission is taken back later
            allow("p384", True)
            https.json("PUT", "/api/blueprints/p384", cert=adm, body=p384_blueprint)
            allow("p384", False)
            error = https.json("POST", "/api/invitations/p384", cert=adm, expect=400, body={
                "subject_mode": "SIMPLE_DNS", "req_simple_dns": {"name": "p384admin.lan"}})["detail"]
            check("can't sign in to TinyPKI" in error, f"administrator invitation: {error}")

            # allowing it must not turn certificates that exist into administrator certificates
            error = allow("admin", True, 409)["error"]
            check(serial_of(first[0]) in error["message"], f"existing certificates: {error}")
            https.json("POST", "/api/x509/revoke", cert=adm, body={"serial_no": serial_of(first[0]), "reason": "superseded"})
            allow("admin", True)
            second = impostor("impostor2")
            check(me(second)[0] == 200, f"allowed provisioner: {me(second)}")
            allow("admin", False)
            check(me(second) == (401, "CLIENT_CERT_FOREIGN_PROVISIONER"), f"forbidden again: {me(second)}")
            allow("no-such", True, 404)

            # from the command line, for when nobody can sign in: only warns
            out = dc("exec", "-T", "webapp", "python3", "-m", "app.cli", "allow-sign-in", "admin").stdout
            check("WARNING" in out and serial_of(second[0]) in out and me(second)[0] == 200, f"allow-sign-in: {out}")

            allow("admin", False)
            check(allowed() == {"tinypki": True, "admin": False, "p384": False}, f"allowed at the end: {allowed()}")
            https.json("DELETE", "/api/provisioners/admin", cert=adm, expect=204)
            https.json("POST", "/api/x509/revoke", cert=adm, body={"serial_no": serial_of(second[0]), "reason": "superseded"})

        with step("bundle: CRL, verified with openssl"):
            # by the webapp in one piece, which has a length, and not line by line
            sizes = dc("exec", "-T", "webapp", "python3", "-c", "import urllib.request\n"
                       "for name in ('crl', 'roots.pem', 'intermediates.pem'):\n"
                       "    r = urllib.request.urlopen(f'http://127.0.0.1:8080/public/api/{name}')\n"
                       "    print(r.headers['Content-Length'] == str(len(r.read())))").stdout.split()
            check(sizes == ["True"] * 3, f"answers of the webapp with a length: {sizes}")
            status, crl_der, headers = https.request("GET", "/public/api/crl")
            check(status == 200, f"CRL: HTTP {status}")
            crl = os.path.join(workdir, "crl.pem")
            der = os.path.join(workdir, "crl.der")
            open(der, "wb").write(crl_der)
            openssl("crl", "-inform", "der", "-in", der, "-out", crl)
            status, inter, _ = https.request("GET", "/public/api/intermediates.pem")
            inter_file = os.path.join(workdir, "intermediates.pem")
            open(inter_file, "wb").write(inter)

            def verify(cert):
                return run(["openssl", "verify", "-CAfile", https.cafile, "-untrusted", inter_file, "-crl_check",
                            "-CRLfile", crl, cert], check_rc=False)

            check(verify(adm[0]).returncode == 0, f"valid cert: {verify(adm[0]).stdout}")

            # reasons are CRLReason codes: privilegeWithdrawn (bob was removed) is 9 and aACompromise 10, not 8,
            # which would be removeFromCRL and leave the certificate valid
            https.json("POST", "/api/x509/revoke", cert=adm,
                       body={"serial_no": serial_of(alice[0]), "reason": "aACompromise"})

            def crl_text() -> str:
                open(der, "wb").write(https.request("GET", "/public/api/crl")[1])
                openssl("crl", "-inform", "der", "-in", der, "-out", crl)
                return openssl("crl", "-in", crl, "-noout", "-text")

            wait_until(lambda: all(reason in crl_text() for reason in ("Privilege Withdrawn", "AA Compromise")),
                       "the CRL to list the new revocations with their reasons", timeout=60)
            for name, cert in (("bob", bob[0]), ("alice", alice[0])):
                refused = verify(cert)
                check(refused.returncode != 0 and "revoked" in (refused.stdout + refused.stderr),
                      f"{name}: {refused.stdout}")
            revoked = verify(adm2[0])
            check(revoked.returncode != 0 and "revoked" in (revoked.stdout + revoked.stderr), revoked.stdout)

        with step("bundle: the cache of Step CA's public endpoints can be turned off"):
            probe = ("import asyncio\n"
                     "from app.internal.cached_upstream import cached_upstream_request as get\n"
                     "async def main(): print((await get('/1.0/crl')).time_generated != (await get('/1.0/crl')).time_generated)\n"
                     "asyncio.run(main())")
            for interval, fresh in (("0", "True"), ("10", "False")):
                out = dc("exec", "-T", "-e", f"PUBLIC_PROXY_CACHE_INTERVAL={interval}", "webapp", "python3", "-c", probe)
                check(out.stdout.split()[-1] == fresh, f"cache interval {interval}: {out.stdout}")

        with step("bundle: Step CA or its database is unavailable"):
            inv = https.json("POST", "/api/invitations/users", cert=adm, body={
                "subject_mode": "DEFAULT", "req_default": {"subject_common_name": "frank", "subject_alt_names": ["dns:frank"]}})
            frank = redeem_client_side(https, workdir, inv["redeem_code"], "frank", "/CN=frank", "DNS:frank")
            revoke = {"serial_no": serial_of(frank[0]), "reason": "superseded"}
            dc("stop", "-t", "3", "ca")
            error = https.json("POST", "/api/x509/revoke", cert=adm, body=revoke, expect=502)["error"]
            check(error["code"] == "STEPCA_ERROR" and "unable to reach Step CA" in error["message"], f"{error}")
            dc("start", "ca")

            # revocations can't be read: nobody signs in, until they can be again
            grant = ("exec", "-T", "db", "psql", "-q", "-U", "postgres", "stepca", "-c")
            dc(*grant, "REVOKE SELECT ON revoked_x509_certs FROM tinypki")
            wait_until(lambda: https.request("GET", "/api/me", cert=adm)[0] == 503, "sign-in to be refused", timeout=60)
            check(https.json("GET", "/api/me", cert=adm, expect=503)["error"]["code"] == "INDEX_STALE", "stale index")
            dc(*grant, "GRANT SELECT ON revoked_x509_certs TO tinypki")
            wait_until(lambda: https.request("GET", "/api/me", cert=adm)[0] == 200, "sign-in to work again", timeout=30)
            wait_until(lambda: https.request("POST", "/api/x509/revoke", cert=adm, body=revoke)[0] == 200,
                       "Step CA to revoke again", timeout=60)

        with step("bundle: doctor"):
            out = dc("exec", "-T", "webapp", "python", "-m", "app.cli", "doctor", "--deep", check_rc=False)
            check(out.returncode == 0, out.stdout + out.stderr)

        with step("bundle: backup, down -v, restore"):
            out = dc("--profile", "tools", "run", "--rm", "backup").stdout
            name = re.search(r"(tinypki-\d{8}T\d{6}Z\.tar)", out).group(1)
            check(os.stat(os.path.join(backups, name)).st_uid == os.getuid(), "backup must belong to the user")
            refused = dc("--profile", "tools", "run", "--rm", "restore", name, check_rc=False)
            check(refused.returncode != 0 and "must be empty" in refused.stdout, "restore must refuse")

            dc("down", "-v")
            dc("--profile", "tools", "run", "--rm", "restore", name)
            dc("up", "-d", "--wait", timeout=900)
            check("already bootstrapped" in dc.logs("bootstrap"), "bootstrap must be skipped after restore")
            https.wait_ready("TinyPKI after restore")
            check(https.request("GET", "/api/admins", cert=adm)[0] == 200, "administrator certificate after restore")
            status, content, _ = https.request("GET", "/api/admins", cert=adm2)
            check(status == 401, f"revoked certificate after restore: {status}")
            invitations = https.json("GET", "/api/invitations", cert=adm)["invitations"]
            check(any(i["subject_common_name"] == "alice" for i in invitations), "invitations after restore")

        with step("bundle: a flood from one address leaves the portal to others"):
            with ThreadPoolExecutor(1) as pool:
                flood = pool.submit(dc, "exec", "-T", "-w", "/webapp", "webapp", "python3", "-c", FLOOD, "5", "10.1.2.3", timeout=120)
                statuses = []
                while not flood.done() and len(statuses) < 60:
                    statuses.append(https.request("GET", "/public/api/redeem/providers")[0])
                    time.sleep(0.1)
                answers = json.loads(flood.result().stdout)
            check(len(statuses) > 10 and set(statuses) == {200}, f"another address during the flood: {statuses}")
            check(answers["429"] > 500, f"answers to the flood: {answers}")

        with step("bundle: redeeming is rate limited"):
            statuses = [https.request("POST", "/public/api/redeem/init", body={"redeem_code": "AAAA-AAAA-AAAA-AAAA-AAAA"})[0]
                        for _ in range(40)]
            check(statuses[0] == 403 and statuses[-1] == 429 and set(statuses) == {403, 429}, f"rate limit: {statuses}")
            check(https.request("GET", "/public/healthz")[0] == 200, "other endpoints aren't limited")
            # counted in several threads, with more addresses than it remembers
            out = dc("exec", "-T", "webapp", "python3", "-c", """
import sys
from concurrent.futures import ThreadPoolExecutor
from app.internal import rate_limit
rate_limit.MAX_TRACKED = 500
sys.setswitchinterval(1e-6)
limit = rate_limit.RateLimit(5)
def count(thread):
    return sum(limit.allow(f"10.{thread}.{i >> 8 & 255}.{i & 255}") for i in range(20000))
with ThreadPoolExecutor(8) as pool:
    print("allowed", sum(pool.map(count, range(8))))
""", check_rc=False)
            check("allowed 160000" in out.stdout, f"many addresses at once: {out.stdout[-300:]} {out.stderr[-300:]}")
    except Exception:
        if not args.keep:
            log(dc.logs("bootstrap")[-3000:])
            log(dc.logs("webapp")[-3000:])
        raise
    finally:
        if not args.keep:
            dc("--profile", "tools", "down", "-v", check_rc=False)


# --- attach ---

def test_attach(args, workdir: str) -> None:
    ca_pw = os.path.join(workdir, "ca_pw")
    db_pw = os.path.join(workdir, "stepca_db_pw")
    open(ca_pw, "w").write("ca-password-e2e-0123456789abcdef\n")
    open(db_pw, "w").write("stepca-db-password-e2e\n")
    os.chmod(ca_pw, 0o644)
    os.chmod(db_pw, 0o644)

    tag = os.environ.get("TINYPKI_VERSION", "4")
    override = os.path.join(workdir, "attach.override.yml")
    open(override, "w").write(f"""
services:
  bootstrap:
    networks: [default, ext]
  webapp:
    networks: [default, ext]
networks:
  ext:
    name: {ATTACH_NETWORK}
    external: true
""")
    env = {
        "TINYPKI_HOSTNAME": ATTACH_HOST, "TINYPKI_PORTAL_PORT": str(ATTACH_HTTPS_PORT),
        "TINYPKI_HTTP_PORT": str(ATTACH_HTTP_PORT),
        "TINYPKI_ADMIN_HOSTNAME": ATTACH_HOST, "TINYPKI_ADMIN_PORT": str(ATTACH_ADMIN_PORT),
        "TINYPKI_SERVICES_PORT": str(ATTACH_SERVICES_PORT),
        "STEPCA_URL": "https://ca.ext:9000",
        "STEPCA_DATABASE_URL": f"postgresql://tinypki:tinypki-db-e2e@{EXT_DB}:5432/stepca",
        "TINYPKI_DATABASE_URL": f"postgresql://tinypki:tinypki-db-e2e@{EXT_DB}:5432/tinypki",
        "TINYPKI_BOOTSTRAP_PASSWORD_PATH": ca_pw,
    }
    files = ["compose.attach.yml"] + (["compose.attach.build.yml"] if args.build else []) + [override]
    dc = Compose(ATTACH_PROJECT, files, env)
    https = TinyPKI(f"https://{ATTACH_HOST}:{ATTACH_HTTPS_PORT}", f"https://{ATTACH_HOST}:{ATTACH_ADMIN_PORT}")

    try:
        with step("attach: an existing Step CA with PostgreSQL"):
            run(["docker", "network", "create", ATTACH_NETWORK])
            run(["docker", "run", "-d", "--name", EXT_DB, "--network", ATTACH_NETWORK, "-e", "POSTGRES_PASSWORD=pg",
                 # a locale in which the database only knows the case of A-Z
                 "-e", "POSTGRES_INITDB_ARGS=--locale=C --encoding=UTF8",
                 "--tmpfs", "/var/lib/postgresql", POSTGRES_IMAGE])
            wait_until(lambda: run(["docker", "exec", EXT_DB, "pg_isready", "-q", "-U", "postgres"],
                                   check_rc=False).returncode == 0, "external PostgreSQL")
            wait_until(lambda: run(["docker", "exec", EXT_DB, "psql", "-q", "-U", "postgres", "-c",
                                    "CREATE ROLE stepca LOGIN CREATEDB PASSWORD 'stepca-db-password-e2e'"],
                                   check_rc=False).returncode == 0, "external PostgreSQL to accept roles")
            run(["docker", "exec", EXT_DB, "psql", "-q", "-U", "postgres", "-c", "CREATE DATABASE stepca OWNER stepca"])
            run(["docker", "run", "-d", "--name", EXT_CA, "--network", ATTACH_NETWORK, "--network-alias", "ca.ext",
                 "-v", f"{ca_pw}:/run/ca_pw:ro", "-v", f"{db_pw}:/run/db_pw:ro",
                 "-e", "STEPCA_PASSWORD_FILE=/run/ca_pw", "-e", f"STEPCA_DB_HOST={EXT_DB}",
                 "-e", "STEPCA_DB_PASSWORD_FILE=/run/db_pw", "-e", "STEPCA_INIT_DNS_NAMES=localhost,ca.ext",
                 "-e", f"STEPCA_CRL_IDP_URL=http://{ATTACH_HOST}/public/api/crl",
                 f"ghcr.io/tinypki/tinypki-ca:{tag}"])
            wait_until(lambda: "Serving HTTPS" in run(["docker", "logs", EXT_CA], check_rc=False).stderr
                       + run(["docker", "logs", EXT_CA], check_rc=False).stdout, "external Step CA")
            run(["docker", "exec", EXT_CA, "step", "ca", "certificate", "existing.example", "/tmp/e.crt", "/tmp/e.key",
                 "--provisioner", "admin", "--password-file", "/run/ca_pw"])
            fingerprint = run(["docker", "exec", EXT_CA, "step", "certificate", "fingerprint",
                               "/home/step/certs/root_ca.crt"]).stdout.strip()
            env["STEPCA_FINGERPRINT"] = fingerprint
            root = os.path.join(workdir, "attach-root.pem")
            open(root, "w").write(run(["docker", "exec", EXT_CA, "cat", "/home/step/certs/root_ca.crt"]).stdout)
            https.cafile = root

        with step("attach: database grants from docs/attach.md"):
            sql = open(os.path.join(ROOT, "docs", "attach.md")).read()
            block = re.search(r"```sql\n(.*?)```", sql, re.S).group(1).replace("<long random password>",
                                                                             "tinypki-db-e2e")
            run(["docker", "exec", "-i", EXT_DB, "psql", "-v", "ON_ERROR_STOP=1", "-q", "-U", "postgres"], input=block)

        with step("attach: start TinyPKI, existing certificates are indexed"):
            dc("up", "-d", *(["--build"] if args.build else []), "--wait", "webapp", timeout=1800)
            out = wait_until(lambda: (lambda o: o if "Index: x509_certs 1/1" in o or "x509_certs 1/1" in o else None)(
                dc("exec", "-T", "webapp", "python", "-m", "app.cli", "doctor", check_rc=False).stdout),
                "the existing certificate to be indexed", timeout=60)
            check("SELECT on the three indexed tables only" in out, out)

        with step("attach: bootstrap and sign in through Caddy"):
            boot = dc("--profile", "bootstrap", "run", "--rm", "bootstrap").stdout
            check("Created provisioner 'tinypki'" in boot and "WARNING" not in boot, boot[-2000:])
            check("Replaced the P-256 key" not in boot, "keys of an existing Step CA must stay as they are")
            code = invitation_code(boot)
            dc("up", "-d", "--wait", timeout=600)
            https.wait_ready("Caddy")
            check_server_key(ATTACH_HTTPS_PORT, ATTACH_HOST)
            adm = redeem_client_side(https, workdir, code, "attach-adm", "/CN=tinyadmin", "DNS:tinyadmin")
            check(https.request("GET", "/api/admins", cert=adm)[0] == 200, "attach: admin sign-in")
            check(https.request("GET", "/api/admins")[0] == 401, "attach: no certificate")
            certs = https.json("GET", "/api/x509/certs?search=existing", cert=adm)["result"]["data"]
            check([c["subject_name"] for c in certs] == ["CN=existing.example"], f"existing certs: {certs}")
            key = https.json("GET", "/api/step-ca/provisioners/admin", cert=adm)["jwk"]
            check(key["algorithm"] == "EC P-256", f"the existing provisioner's key: {key}")

        with step("attach: an administrator's name with letters outside of ASCII"):
            invitation = {"subject_mode": "DEFAULT",
                          "req_default": {"subject_common_name": "Żaneta Łoś", "subject_alt_names": ["dns:zaneta.lan"]}}
            code = https.json("POST", "/api/invitations/admin", cert=adm, body=invitation)["redeem_code"]
            cert = redeem_client_side(https, workdir, code, "zaneta", "/CN=Żaneta Łoś", "DNS:zaneta.lan")
            me = https.json("GET", "/api/me", cert=cert)
            check((me["identity"], me["common_name"]) == ("zaneta.lan", "Żaneta Łoś"), f"sign-in: {me}")
            admins = {a["identity"]: a["valid_certificates"] for a in https.json("GET", "/api/admins", cert=adm)["admins"]}
            check(admins["zaneta.lan"] == [serial_of(cert[0])], f"administrators: {admins}")
            https.json("DELETE", "/api/admins/zaneta.lan", cert=adm, expect=204)
            status, content, _ = https.request("GET", "/api/me", cert=cert)
            check(status == 401 and b"CLIENT_CERT_REVOKED" in content, f"removed: {status} {content[:200]!r}")

        with step("attach: a service behind the reverse proxy"):
            service = Http(https.json("POST", "/api/services", cert=adm, expect=201, body={
                "name": "Service", "hostname": ATTACH_SERVICE_HOST, "upstream": "http://10.255.255.1:1",
                "collaborators": ["tinyadmin"]})["url"], https.cafile)
            wait_until(lambda: service.request("GET", "/", cert=adm)[0] == 502, "Caddy to take it over (nothing answers behind it)", timeout=60)
            check(no_answer(service), "nothing is said without a certificate")
            https.json("DELETE", "/api/services/Service", cert=adm, expect=204)

        with step("attach: doctor --deep"):
            out = dc("exec", "-T", "webapp", "python", "-m", "app.cli", "doctor", "--deep", check_rc=False)
            check(out.returncode == 0, out.stdout + out.stderr)

        with step("attach: access is regained when no provisioner is allowed for signing in"):
            def cli(*args: str):
                return dc("exec", "-T", "webapp", "python", "-m", "app.cli", *args, check_rc=False)

            def sql(query: str) -> str:
                return run(["docker", "exec", EXT_DB, "psql", "-qAt", "-U", "postgres", "tinypki", "-c", query]).stdout.strip()

            sql("UPDATE tinyjwkprovisioner SET allows_sign_in = false")
            check(https.request("GET", "/api/admins", cert=adm)[0] == 401, "nothing is allowed")
            check("no provisioner is allowed" in cli("doctor").stdout, "doctor must notice")
            # bootstrap with an existing provisioner allows it, as nothing else is
            boot = dc("--profile", "bootstrap", "run", "--rm", "bootstrap", "python3", "-m", "app.cli", "bootstrap", "--provisioner",
                      "admin", "--provisioner-password-file", "/run/secrets/bootstrap/stepca_password").stdout
            check("Allowed signing in to TinyPKI with certificates of provisioner 'admin'" in boot, boot[-1500:])
            check(https.request("GET", "/api/admins", cert=adm)[0] == 401, "tinypki isn't allowed")
            # the only blueprint uses tinypki
            link = cli("admin-link", "tinyadmin")
            check(link.returncode == 1 and "allow-sign-in" in link.stderr, f"admin-link: {link.stdout}{link.stderr}")
            check(cli("allow-sign-in", "tinypki").returncode == 0, "allow-sign-in")
            check(https.request("GET", "/api/admins", cert=adm)[0] == 200, "tinypki is allowed again")
            check(cli("admin-link", "tinyadmin").returncode == 0, "admin-link works again")
    except Exception:
        if not args.keep:
            log(run(["docker", "logs", EXT_CA], check_rc=False).stderr[-2000:])
            log(dc.logs("webapp")[-3000:])
        raise
    finally:
        if not args.keep:
            dc("--profile", "bootstrap", "down", "-v", check_rc=False)
            run(["docker", "rm", "-f", EXT_CA, EXT_DB], check_rc=False)
            run(["docker", "network", "rm", ATTACH_NETWORK], check_rc=False)


# --- access: identity providers, one-time codes, operators ---

class Browser:
    """Keeps cookies, and signs in with the providers of mock_services.py."""
    # "code" and "state" of every answer of a provider
    answers: set[str] = set()

    def __init__(self, https: Http):
        self.https, self.cookies = https, {}  # by the site they belong to
        self.mock = Http(f"https://{MOCK_HOST}:{MOCK_PORT}", https.cafile)

    def request(self, method: str, path: str, **kw):
        cookies = self.cookies.setdefault(self.https.site(path).base, {})
        cookie = "; ".join(f"{k}={v}" for k, v in cookies.items())
        status, content, headers = self.https.request(method, path, headers={"Cookie": cookie} if cookie else {}, **kw)

        for name, value in headers.items():
            if name.lower() == "set-cookie":
                check(all(a in value for a in ("Secure", "HttpOnly", "SameSite=lax", "Path=/")), f"cookie: {value}")
                cookies[value.partition("=")[0]] = value.partition("=")[2].partition(";")[0]

        return status, content, headers

    def json(self, method: str, path: str, *, expect: int = 200, **kw):
        status, content, _ = self.request(method, path, **kw)
        check(status == expect, f"{method} {path}: expected HTTP {expect}, got {status}: {content[:300]!r}")
        return json.loads(content) if content else None

    def redeem(self, method: str, path: str, expect: int = 200, **body):
        return self.json(method, f"/public/api/redeem/{path}", expect=expect, **({"body": body} if method == "POST" else {}))

    def to_provider(self, user: dict, url: str) -> str:
        """Signs in as the user; returns the address that the provider sends the browser to."""
        check(url.startswith(self.mock.base), f"not the provider: {url}")
        self.mock.json("POST", "/control/user", body=user)
        status, _, headers = self.mock.request("GET", url.removeprefix(self.mock.base))
        check(status == 302 and headers["Location"].startswith(self.https.base), f"provider: {status} {headers}")
        answer = urllib.parse.parse_qs(urllib.parse.urlsplit(headers["Location"]).query)
        self.answers.update(v for name in ("code", "state") for v in answer.get(name, []))
        return headers["Location"].removeprefix(self.https.base)

    def sign_in(self, user: dict, provider: str | None = None) -> dict:
        """Returns the session afterwards."""
        query = "?" + urllib.parse.urlencode({"provider": provider}) if provider else ""
        status, _, headers = self.request("GET", f"/public/api/redeem/sign-in{query}")
        check(status == 303, f"sign-in: {status}")
        status, _, headers = self.request("GET", self.to_provider(user, headers["Location"]))
        check((status, headers["Location"]) == (303, "/access"), f"callback: {status} {headers}")
        return self.redeem("GET", "session")

    def confirm(self, step_: dict, to: str) -> None:
        """With the code that was sent."""
        self.redeem("POST", "send-code", 204, step=step_["id"])
        self.redeem("POST", "verify-code", 204, step=step_["id"], code=self.sent_code(to))

    def sent_code(self, to: str) -> str:
        texts = [m["text"] for m in self.mock.json("GET", "/control/messages") if m["to"] == to]
        check(bool(texts), f"nothing was sent to {to}")
        return re.search(r"\b\d{6}\b", texts[-1]).group()

    def collect(self, workdir: str, name: str, subject: str, san: str, **start) -> tuple[str, str]:
        init = self.redeem("POST", "start", **start)
        key, csr = new_csr(workdir, name, subject, san)
        res = self.redeem("POST", "client-side", token=init["token"], csr=open(csr).read())
        cert = os.path.join(workdir, f"{name}.pem")
        open(cert, "w").write(res["certChain"])
        return cert, key


def at_once(*requests) -> list[int]:
    """Statuses of requests, each a function, that are sent at the same moment."""
    barrier = threading.Barrier(len(requests))

    def send(request) -> int:
        barrier.wait()
        return request()[0]

    with ThreadPoolExecutor(len(requests)) as pool:
        return list(pool.map(send, requests))


# As many requests at once as the DMZ sends for the portal, from many addresses or from the given one: 18 look for a session that doesn't exist, 4 try
# codes, and 10 send tokens that aren't any. Runs in the webapp's container; prints how many got which status.
FLOOD = """
import collections, http.client, json, multiprocessing, random, sys, time
from app.config import DMZ_AUTH_TOKEN

POSTS = {"init": {"redeem_code": "AAAA-AAAA-AAAA-AAAA-AAAA"}, "server-side": {"token": "aaaa.bbbb.cccc.dddd.eeee"}}

def flood(path, until, results):
    counts = collections.Counter()
    while time.time() < until:
        connection = http.client.HTTPConnection("127.0.0.1", 8080, timeout=40)
        headers = {"X-TinyPKI-Proxy": DMZ_AUTH_TOKEN, "X-Forwarded-For": sys.argv[2] if len(sys.argv) > 2 else "10." + ".".join(str(random.randrange(256)) for _ in range(3)),
                   "Cookie": "__Host-tinypki-enrollment=" + "x" * 43, "Content-Type": "application/json"}
        try:
            if path in POSTS:
                connection.request("POST", f"/public/api/redeem/{path}", json.dumps(POSTS[path]), headers)
            else:
                connection.request("GET", "/public/api/redeem/session", headers=headers)
            counts[str(connection.getresponse().status)] += 1
        except OSError as e:
            counts[type(e).__name__] += 1
        connection.close()
    results.put(counts)

processes = multiprocessing.get_context("fork")
results, until = processes.Queue(), time.time() + float(sys.argv[1])
senders = [processes.Process(target=flood, args=(path, until, results)) for path in ["session"] * 18 + ["init"] * 4 + ["server-side"] * 10]
for sender in senders: sender.start()
print(json.dumps(sum((results.get() for _ in senders), collections.Counter())))
"""


def test_access(args, workdir: str) -> None:
    files_dir = os.path.join(workdir, "mock")
    os.makedirs(files_dir)
    os.chmod(workdir, 0o755)
    shutil.copy(os.path.join(ROOT, "tests", "e2e", "mock_services.py"), files_dir)
    override = os.path.join(workdir, "access.override.yml")
    open(override, "w").write(f"""
services:
  webapp:
    environment:
      TINYPKI_TWILIO_API_URL: https://{MOCK_HOST}:{MOCK_PORT}
      TINYPKI_REDEEM_RATE_LIMIT: "1000"
  caddy-admin:
    networks:
      default:
        aliases: [{ACCESS_ADMIN_HOST}]
  caddy-portal:
    environment:
      # Step CA's ACME server plays a public one, which the system would trust
      SSL_CERT_FILE: /run/tinypki/portal/root.pem
    networks: [edge, extranet, default]
  # the "public" CA checks the hostnames here, as over the Internet
  caddy-http:
    networks:
      edge: {{}}
      default:
        aliases: [{ACCESS_HOST}, {SERVICE_HOST}]
  gateway:
    environment:
      SSL_CERT_FILE: /run/tinypki/gateway/root.pem
    networks: [edge, extranet, default]
""")
    env = {"TINYPKI_HOSTNAME": ACCESS_HOST, "TINYPKI_PORTAL_PORT": str(ACCESS_HTTPS_PORT),
           "TINYPKI_HTTP_PORT": str(ACCESS_HTTP_PORT), "STEPCA_PORT": "19001", "TINYPKI_CA_NAME": "E2E Works",
           "TINYPKI_ADMIN_HOSTNAME": ACCESS_ADMIN_HOST, "TINYPKI_ADMIN_PORT": str(ACCESS_ADMIN_PORT),
           "TINYPKI_SERVICES_PORT": str(ACCESS_SERVICES_PORT), "TINYPKI_SERVICES_HSTS": "True", "TINYPKI_IPV6": "true",
           "TINYPKI_PUBLIC_ACME": "https://ca:9000/acme/public/directory", "TINYPKI_PUBLIC_ACME_EMAIL": "pki@e2e.test",
           "TINYPKI_LANDING_URL": "https://intranet.e2e.test", "TINYPKI_ENABLE_OIDC": "true", "TINYPKI_ENABLE_OAUTH": "true",
           "TINYPKI_SMTP_HOST": MOCK_HOST, "TINYPKI_SMTP_USERNAME": "mailer", "TINYPKI_SMTP_PASSWORD": "e2e-smtp",
           "TINYPKI_SMTP_FROM": "pki@e2e.test", "TINYPKI_TWILIO_ACCOUNT_SID": "AC" + "0" * 32,
           "TINYPKI_TWILIO_AUTH_TOKEN": "e2e-twilio-token", "TINYPKI_TWILIO_FROM": "+15005550006"}
    dc = Compose(ACCESS_PROJECT, ["compose.yml"] + (["compose.build.yml"] if args.build else []) + [override], env)
    https = TinyPKI(f"https://{ACCESS_HOST}:{ACCESS_HTTPS_PORT}", f"https://{ACCESS_ADMIN_HOST}:{ACCESS_ADMIN_PORT}")
    tag = os.environ.get("TINYPKI_VERSION", "4")

    try:
        with step("access: name of the CA, Caddy's certificate from TINYPKI_PUBLIC_ACME"):
            dc("up", "-d", *(["--build"] if args.build else []), "--wait", "caddy-admin", timeout=1800)
            dc("exec", "-T", "ca", "step", "ca", "provisioner", "add", "public", "--type", "ACME", "--admin-subject", "step",
               "--admin-provisioner", "admin", "--admin-password-file", "/run/secrets/ca/password",
               "--ca-url", "https://localhost:9000", "--root", "/home/step/certs/root_ca.crt")
            dc("up", "-d", "--wait", timeout=300)
            root = os.path.join(workdir, "access-root.pem")
            open(root, "w").write(dc("exec", "-T", "ca", "cat", "/home/step/certs/root_ca.crt").stdout)
            subject = openssl("x509", "-in", root, "-noout", "-subject", "-nameopt", "RFC2253")
            check("CN=E2E Works Root CA" in subject and "O=E2E Works" in subject, f"root: {subject}")
            https.cafile = root
            https.wait_ready("Caddy (certificate via ACME)")
            issuer = openssl("x509", "-noout", "-issuer", input=server_cert(ACCESS_HTTPS_PORT, ACCESS_HOST))
            check("E2E Works Intermediate CA" in issuer, f"Caddy's certificate: {issuer}")
            adm = redeem_client_side(https, workdir, invitation_code(dc.logs("bootstrap")), "access-adm", "/CN=tinyadmin",
                                     "DNS:tinyadmin")
            me = https.json("GET", "/api/me", cert=adm)
            check(me["role"] == "ADMIN", f"administrator: {me}")

        def admin(method: str, path: str, expect: int = 200, cert=adm, **body):
            return https.json(method, f"/api/{path}", cert=cert, expect=expect, **({"body": body} if body else {}))

        def code_of(response: dict) -> str:
            return response["error"]["code"]

        with step("access: servers obtain certificates with ACME through Caddy"):
            check(https.request("GET", "/acme/servers/directory")[0] == 404, "there is no such provisioner yet")
            created = admin("POST", "step-ca/provisioners", 201, name="servers", type="ACME", acme={"challenges": ["HTTP_01"]})
            base = f"https://{ACCESS_ADMIN_HOST}:{ACCESS_ADMIN_PORT}/acme/servers"
            check(created["acme_directory"] == f"{base}/directory", f"address in the panel: {created['acme_directory']}")
            directory = https.json("GET", "/acme/servers/directory")
            check(directory["newOrder"] == f"{base}/new-order", f"addresses for clients, with the port: {directory}")
            status, content, _ = https.panel.request("GET", "/acme/servers/new-order")
            check(status == 405 and b"acme:error:malformed" in content, f"the acme service checks requests: {status} {content[:200]!r}")
            # the rest of Step CA's API, however it's written; what isn't ACME needs a certificate
            for path in ("/acme/servers/../../admin/provisioners", "/acme/servers%2F..%2F..%2Fadmin/provisioners",
                         "/2.0/acme/servers/directory", "/acme/../admin/provisioners", "/acme/%2e%2e/admin/provisioners",
                         "/acme/%252e%252e/admin/provisioners", "/acme/servers/../../provisioners",
                         "/acme/servers/%2e%2e/%2e%2e/roots.pem", "/admin/provisioners",
                         "/provisioners", "/1.0/sign", "/health", "/acme", "/acme/", "/acme/servers"):
                status, content, _ = https.panel.request("GET", path)
                check(status in (400, 401, 404) and b"provisioner" not in content.lower(), f"{path}: {status} {content[:200]!r}")
            status, content, _ = Http(https.base, root).request("GET", "/acme/servers/directory")
            check(b"newOrder" not in content, f"ACME isn't on the extranet: {status} {content[:200]!r}")

            # another Caddy plays the server; both it and Step CA have to reach the other one
            client = os.path.join(files_dir, "acme-client")
            open(client, "w").write(f"""{{
                acme_ca https://{ACCESS_ADMIN_HOST}/acme/servers/directory
                acme_ca_root /root.pem
            }}
            {ACME_CLIENT_HOST} {{
                respond "hello"
            }}""")
            os.chmod(client, 0o644)
            os.chmod(root, 0o644)
            run(["docker", "run", "-d", "--name", ACME_CLIENT, "--network", f"{ACCESS_PROJECT}_default",
                 "--network-alias", ACME_CLIENT_HOST, "-p", f"127.0.0.1:{ACME_CLIENT_PORT}:443", "-v", f"{root}:/root.pem:ro",
                 "-v", f"{client}:/etc/caddy/Caddyfile:ro", CADDY_IMAGE])
            server = Http(f"https://{ACME_CLIENT_HOST}:{ACME_CLIENT_PORT}", root)
            wait_until(lambda: server.request("GET", "/")[1] == b"hello", "the server's certificate", timeout=60)
            certs = wait_until(lambda: admin("GET", f"x509/certs?search={ACME_CLIENT_HOST}")["result"]["data"],
                               "the certificate to be indexed", timeout=30)
            check([c["provisioner_name"] for c in certs] == ["servers"], f"the server's certificate: {certs}")

        with step("access: start the identity providers, SMTP and Twilio"):
            dc("exec", "-T", "ca", "sh", "-c", f"step ca certificate {MOCK_HOST} /tmp/m.crt /tmp/m.key --provisioner admin "
               "--provisioner-password-file /run/secrets/ca/password --ca-url https://localhost:9000 "
               "--root /home/step/certs/root_ca.crt")
            for source, name in (("m.crt", "cert.pem"), ("m.key", "key.pem")):
                path = os.path.join(files_dir, name)
                open(path, "w").write(dc("exec", "-T", "ca", "cat", f"/tmp/{source}").stdout)
                os.chmod(path, 0o644)
            run(["docker", "run", "-d", "--name", MOCK, "--network", f"{ACCESS_PROJECT}_default", "--network-alias", MOCK_HOST,
                 "-p", f"127.0.0.1:{MOCK_PORT}:{MOCK_PORT}", "-v", f"{files_dir}:/mock:ro",
                 f"ghcr.io/tinypki/tinypki:{tag}", "python3", "/mock/mock_services.py", MOCK_HOST, str(MOCK_PORT), "/mock"])
            mock = f"https://{MOCK_HOST}:{MOCK_PORT}"
            wait_until(lambda: Http(mock, https.cafile).request("GET", "/oidc/jwks")[0] == 200, "the mock services", timeout=30)

        github = {"kind": "OAUTH2", "client_id": "tinypki", "client_secret": "e2e:secret/+", "scopes": "read:user",
                  "authorization_url": f"{mock}/github/authorize", "token_url": f"{mock}/github/token",
                  "data_urls": {n: f"{mock}/github/api/{n}" for n in ("user", "emails", "orgs")},
                  "mapping": {"id": "user.id", "username": "user.login", "email": "emails[?primary].email | [0]",
                              "email_verified": "emails[?primary].verified | [0]", "groups": "orgs[].login"}}
        oidc = {"kind": "OIDC", "client_id": "tinypki", "client_secret": "e2e:secret/+", "scopes": "openid email",
                "issuer": f"{mock}/oidc", "mapping": {"username": "preferred_username", "email": "email",
                                                      "email_verified": "email_verified", "department": "org.department"}}

        def gh_user(id_: int, login: str, *orgs: str, verified: bool = True) -> dict:
            return {"user": {"id": id_, "login": login}, "orgs": [{"login": o} for o in orgs],
                    "emails": [{"email": "old@e2e.test", "primary": False, "verified": True},
                               {"email": f"{login}@e2e.test", "primary": True, "verified": verified}]}

        with step("access: identity providers are configured and tested"):
            admin("POST", "identity-providers", 201, name="GitHub", **github)
            check(code_of(admin("POST", "identity-providers", 409, name="GitHub", **github)) == "IDENTITY_PROVIDER_EXISTS", "409")
            for wrong in ({"token_url": "http://x.test/"}, {"mapping": {"username": "user.login"}}, {"issuer": "https://x.test"},
                          {"mapping": {"id": "user.["}}, {"mapping": {"id": "user.id", "No Spaces": "x"}}):
                admin("POST", "identity-providers", 422, name="x", **{**github, **wrong})
            for wrong in ({"mapping": {"id": "sub"}}, {"scopes": "email"}, {"issuer": None}):
                admin("POST", "identity-providers", 422, name="x", **{**oidc, **wrong})
            admin("POST", "identity-providers", 201, name="Work / SSO", **{**oidc, "client_secret": "wrong"})
            providers = admin("GET", "identity-providers")
            check(providers["redirect_uri"] == f"{https.base}/public/api/redeem/callback", f"{providers}")
            check("e2e:secret" not in json.dumps(providers) and "client_secret" not in json.dumps(providers), "secret exposed")

            def test_provider(browser: Browser, user: dict, name: str = "Work / SSO") -> dict:
                url = browser.json("POST", f"/api/identity-providers/{urllib.parse.quote(name, safe='')}/test", cert=adm)["url"]
                callback = browser.to_provider(user, url)
                status, _, headers = browser.request("GET", callback)
                # the provider only knows the extranet's address, which sends the administrator back to the panel
                check(status == 303 and headers["Location"].startswith(f"{https.panel.base}/api/"), f"callback: {status} {headers}")
                status, _, headers = browser.request("GET", headers["Location"].removeprefix(https.panel.base), cert=adm)
                check(headers["Location"] == "/identity-providers?tested", f"back from the test: {status} {headers}")
                # nobody else learns the panel's address: neither with an answer that has been used, nor with one that is made up
                for state in (urllib.parse.parse_qs(urllib.parse.urlsplit(callback).query)["state"][0], "test." + "a" * 43):
                    check(state.startswith("test."), state)
                    headers = https.request("GET", f"/public/api/redeem/callback?code=x&state={state}")[2]
                    check(headers["Location"] == "/access?sign-in=expired", f"an answer to no test: {headers}")
                return browser.json("GET", "/api/identity-provider-test", cert=adm)

            zoe = {"sub": "z-1", "claims": {"preferred_username": "zoe", "org": {"department": "IT"}},
                   "userinfo": {"email": "Zoe@e2e.test", "email_verified": False}}
            browser = Browser(https)
            result = test_provider(browser, zoe)
            check("invalid_client" in result["error"] and result["profile"] is None, f"wrong secret: {result}")
            path = "identity-providers/Work%20%2F%20SSO"
            admin("PUT", path, **oidc)
            admin("PUT", path, **{**oidc, "client_secret": None})  # keeps it
            result = test_provider(browser, zoe)
            check(result["error"] is None and result["data"]["email"] == "Zoe@e2e.test", f"{result}")
            check({k: result["profile"][k] for k in ("id", "username", "email", "email_verified", "custom")}
                  == {"id": "z-1", "username": "zoe", "email": "zoe@e2e.test", "email_verified": False,
                      "custom": {"department": ["IT"]}}, f"{result['profile']}")
            check("another provider" in test_provider(browser, {**zoe, "iss": "https://evil.test"})["error"], "issuer")
            check("invalid" in test_provider(browser, {**zoe, "forged": True})["error"], "signature")
            check("another sign-in" in test_provider(browser, {**zoe, "claims": {"nonce": "x"}})["error"], "nonce")
            check("access_denied" in test_provider(browser, {"deny": True})["error"], "denied")
            # like a GitHub App in an organization: no scopes, and 404 for those who aren't members
            app = {**github, "scopes": "", "data_urls": {n: f"{mock}/github/api/{n}" for n in ("user", "emails", "membership")},
                   "mapping": {**github["mapping"], "groups": "[membership][?state=='active'].organization.login"}}
            admin("POST", "identity-providers", 201, name="GitHub App", **app)
            check("scope" not in browser.json("POST", "/api/identity-providers/GitHub%20App/test", cert=adm)["url"], "empty scope")
            for state, groups in (("active", ["staff"]), ("pending", []), (None, [])):
                user = gh_user(7, "gus")
                if state:
                    user["membership"] = {"state": state, "organization": {"login": "staff"}}
                result = test_provider(browser, user, "GitHub App")
                check(result["error"] is None and result["profile"]["groups"] == groups, f"membership {state}: {result}")
            user.pop("user")
            check("user's id" in test_provider(browser, user, "GitHub App")["error"], "no user data")
            admin("DELETE", "identity-providers/GitHub%20App", 204)
            # a test never leads to a certificate
            check(browser.redeem("GET", "session") == {**browser.redeem("GET", "session"), "active": False}, "test session")
            browser.redeem("POST", "start", 403)
            check(browser.redeem("GET", "providers") == {"providers": [], "invitations": True}, "no self-service yet")
            Browser(https).json("GET", "/public/api/redeem/sign-in?provider=GitHub", expect=404)

        with step("access: blueprints for self-service and for operators"):
            blueprint = {"provisioner_name": "tinypki", "not_after": "30d", "subject_mode": "DEFAULT"}
            members = {"provider": "GitHub", "common_name": "{username}", "subject_alt_names": ["email:{email}"],
                       "conditions": [{"attribute": "groups", "values": ["staff", "Staff-IT"]}], "max_certificates": 2}
            for wrong, expect in (({"self_service": members, "grants_role": "OPERATOR"}, 422),
                                  ({"available_to_operators": True, "grants_role": "OPERATOR"}, 422),
                                  ({"self_service": {**members, "common_name": "everybody"}}, 422),
                                  ({"self_service": {**members, "subject_alt_names": []}}, 422),
                                  ({"self_service": {**members, "subject_alt_names": ["email:{username}@x.test"]}}, 422),
                                  ({"self_service": {**members, "provider": "missing"}}, 400),
                                  ({"self_service": {**members, "conditions": [{"attribute": "team", "values": ["x"]}]}}, 400)):
                admin("POST", "blueprints", expect, name="x", **blueprint, **wrong)
            admin("POST", "blueprints", 201, name="members", **blueprint, self_service=members)
            admin("POST", "blueprints", 201, name="it", **blueprint, self_service={
                "provider": "Work / SSO", "subject_alt_names": ["email:{email}"],
                "conditions": [{"attribute": "department", "values": ["IT"]},
                               {"attribute": "email", "operator": "EMAIL_DOMAIN", "values": ["e2e.test"]}]})
            admin("POST", "blueprints", 201, name="guests", **{**blueprint, "subject_mode": "SIMPLE_EMAIL"},
                  available_to_operators=True)
            admin("POST", "blueprints", 201, name="operators", **blueprint, grants_role="OPERATOR")
            check(Browser(https).redeem("GET", "providers") == {"providers": ["GitHub", "Work / SSO"], "invitations": True}, "self-service")

        with step("access: certificates without an invitation (OAuth 2.0)"):
            browser, ann = Browser(https), gh_user(1, "ann", "other", "staff")
            session = browser.sign_in(ann, "GitHub")
            check(session["account"]["username"] == "ann" and [(o["blueprint"], o["common_name"], o["subject_alt_names"],
                  o["steps"], o["problem"]) for o in session["offers"]]
                  == [("members", "ann", ["email:ann@e2e.test"], [], None)], f"{session}")
            cert = browser.collect(workdir, "ann1", "/CN=ann", "email:ann@e2e.test", blueprint="members")
            # the certificate is valid, but isn't for the panel
            me = https.json("GET", "/api/me", cert=cert)
            check((me["identity"], me["role"], me["landing_url"]) == ("ann@e2e.test", None, "https://intranet.e2e.test"), f"{me}")
            check(https.request("GET", "/api/x509/certs", cert=cert)[0] in (401, 403), "not for the panel")

            browser.collect(workdir, "ann2", "/CN=ann", "email:ann@e2e.test", blueprint="members")
            browser.redeem("POST", "start", 400, blueprint="members")
            check("problem" in session["offers"][0] and browser.redeem("GET", "session")["offers"][0]["problem"], "limit")
            browser.redeem("POST", "start", 403, blueprint="it")

            # a new account with the same names; panel users' names; collaborators outside of the organization
            other = Browser(https)
            check(other.sign_in({**ann, "user": {"id": 2, "login": "ann"}}, "GitHub")["offers"][0]["problem"], "taken name")
            check(code_of(other.redeem("POST", "start", 409, blueprint="members")) == "NAME_TAKEN", "taken name")
            other.sign_in(gh_user(3, "TinyAdmin", "staff"), "GitHub")
            check(code_of(other.redeem("POST", "start", 409, blueprint="members")) == "NAME_TAKEN", "administrator's name")
            check(other.sign_in(gh_user(4, "dan", "other"), "GitHub")["offers"] == [], "not a member")
            check(code_of(other.redeem("POST", "start", 403, blueprint="members")) == "NOT_ELIGIBLE", "not a member")

            # answers that don't belong to this browser's sign-in, and used ones
            location = browser.request("GET", "/public/api/redeem/sign-in?provider=GitHub")[2]["Location"]
            callback = browser.to_provider(ann, location)
            for victim in (Browser(https), other):
                check(victim.request("GET", callback)[2]["Location"] == "/access?sign-in=expired", "foreign answer")
            check(browser.request("GET", callback)[2]["Location"] == "/access", "own answer")
            check(browser.request("GET", callback)[2]["Location"] == "/access?sign-in=expired", "used answer")
            check(browser.redeem("GET", "session")["account"]["username"] == "ann", "the sign-in still counts")
            browser.redeem("DELETE", "session", 204)
            check(not browser.redeem("GET", "session")["active"], "started over")

        with step("access: requests at the same moment"):
            def start(b: Browser):
                return lambda: b.request("POST", "/public/api/redeem/start", body={"blueprint": "members"})

            # different accounts that would get the same name
            twins = [Browser(https) for _ in range(5)]  # as many as one address may have at the same time
            for number, twin in enumerate(twins):
                check(not twin.sign_in(gh_user(20 + number, "twin", "staff"), "GitHub")["offers"][0]["problem"], "a free name")
            statuses = at_once(*map(start, twins))
            check(sorted(statuses) == [200] + [409] * 4, f"one name for five accounts: {statuses}")

            # one account, which could have two certificates: only the last request counts, so it can't collect more than it may
            winner = twins[statuses.index(200)]
            with ThreadPoolExecutor(5) as pool:
                started = list(pool.map(lambda _: winner.redeem("POST", "start", blueprint="members"), range(5)))
            csr = open(new_csr(workdir, "twin", "/CN=somebody-else", "email:twin@e2e.test")[1]).read()
            # 400: a certificate request that doesn't fit, but the token does
            statuses = [winner.request("POST", "/public/api/redeem/client-side", body={"token": i["token"], "csr": csr})[0] for i in started]
            check(sorted(statuses) == [400] + [403] * 4, f"one certificate under way: {statuses}")

            # an answer of the provider is used once, and one code is sent
            hasty = Browser(https)
            hasty_user = {"sub": "h-1", "claims": {"preferred_username": "hasty", "org": {"department": "IT"}},
                          "userinfo": {"email": "hasty@e2e.test", "email_verified": False}}
            location = hasty.request("GET", "/public/api/redeem/sign-in?" + urllib.parse.urlencode({"provider": "Work / SSO"}))[2]["Location"]
            callback, answers = hasty.to_provider(hasty_user, location), []
            at_once(*[lambda: answers.append(hasty.request("GET", callback)) or answers[-1]] * 5)
            locations = sorted(headers["Location"] for _, _, headers in answers)
            check(locations == ["/access"] + ["/access?sign-in=expired"] * 4, f"one answer five times: {locations}")
            step_id = hasty.redeem("GET", "session")["offers"][0]["steps"][0]["id"]
            statuses = at_once(*[lambda: hasty.request("POST", "/public/api/redeem/send-code", body={"step": step_id})] * 5)
            check(sorted(statuses) == [204] + [429] * 4, f"one code: {statuses}")

        with step("access: an unverified e-mail address needs a code (OpenID Connect)"):
            browser = Browser(https)
            offer = browser.sign_in(zoe, "Work / SSO")["offers"][0]
            check([(s["type"], s["hint"]) for s in offer["steps"]] == [("EMAIL", "z•••@e2e.test")], f"{offer}")
            check(code_of(browser.redeem("POST", "start", 403, blueprint="it")) == "STEPS_MISSING", "without the code")
            id_ = offer["steps"][0]["id"]
            browser.redeem("POST", "send-code", 204, step=id_)
            check(code_of(browser.redeem("POST", "send-code", 429, step=id_)) == "CODE_TOO_SOON", "again at once")
            right = browser.sent_code("zoe@e2e.test")
            wrong = "000000" if right != "000000" else "000001"
            for _ in range(4):
                check(code_of(browser.redeem("POST", "verify-code", 400, step=id_, code=wrong)) == "CODE_WRONG", "wrong code")
            # somebody else who signs in with the same address can't use the code
            stranger = Browser(https)
            stranger.sign_in({**zoe, "sub": "z-2"}, "Work / SSO")
            check(code_of(stranger.redeem("POST", "verify-code", 400, step=id_, code=right)) == "CODE_EXPIRED", "stranger")
            browser.redeem("POST", "verify-code", 204, step=id_, code=right)
            check(code_of(browser.redeem("POST", "verify-code", 404, step=id_, code=right)) == "OBJECT_NOT_FOUND", "used code")
            browser.collect(workdir, "zoe", "/", "email:zoe@e2e.test", blueprint="it")
            listed = [a for a in admin("GET", "accounts")["accounts"] if a["username"] == "zoe"]
            check([(a["blocked"], a["wrong_codes"]) for a in listed] == [(False, 0)], f"mistyped, then entered correctly: {listed}")

        with step("access: an e-mail address that programs read in different ways counts as none"):
            before = Browser(https).mock.json("GET", "/control/messages")
            for address in ("=?utf-8?q?mallory=40evil.test=2C?=x@e2e.test", "1:victim@e2e.test", "victim@e2e.test,mallory@evil.test",
                            '"mallory@evil.test"@e2e.test', "<mallory@evil.test>@e2e.test", "mallory@evil.test(x)@e2e.test", "x@e2e.test;",
                            # not those that would become another address: a Kelvin sign in lower case, an invisible character
                            "\u212aate@e2e.test", "kate\u200b@e2e.test", "kate@e2e.test\u200b"):
                session = Browser(https).sign_in({**zoe, "sub": "m-1", "userinfo": {"email": address, "email_verified": False}}, "Work / SSO")
                check(session["account"] is not None and session["offers"] == [], f"{address}: {session}")
            # the same with usernames
            for username, expected in (("\u212aate", None), ("ka\u200bte", None), ("Kate", "Kate"), ("Łucja", "Łucja")):
                account = Browser(https).sign_in({**zoe, "sub": "m-2", "claims": {**zoe["claims"], "preferred_username": username}},
                                                 "Work / SSO")["account"]
                check(account["username"] == expected, f"{username!r}: {account}")
            # nor is anything sent to one that is in the database already
            out = dc("exec", "-T", "webapp", "python3", "-c", """
import asyncio
from app.internal.messages import send_code
async def main():
    for address in ("=?utf-8?q?mallory=40evil.test=2C?=x@e2e.test", "1:victim@e2e.test"):
        try:
            await send_code(f"email:{address}", "123456", 10)
            print("sent")
        except Exception as e:
            print(e.reason.name)
asyncio.run(main())
""").stdout.split()
            check([word for word in out if word in ("sent", "MESSAGE_NOT_SENT")] == ["MESSAGE_NOT_SENT"] * 2, f"{out}")
            check(Browser(https).mock.json("GET", "/control/messages") == before, "nothing was sent")

        with step("access: wrong codes block the account that signed in"):
            def yan(address: str) -> dict:
                return {"sub": "y-1", "claims": {**zoe["claims"], "preferred_username": "yan"},
                        "userinfo": {"email": address, "email_verified": False}}

            def yan_account() -> dict:
                return next(a for a in admin("GET", "accounts")["accounts"] if a["subject"] == "y-1")

            def guess(address: str, times: int) -> tuple[Browser, str, str, str]:
                """In a new browser, for an address that yan claims at the provider."""
                b = Browser(https)
                step_id = b.sign_in(yan(address), "Work / SSO")["offers"][0]["steps"][0]["id"]
                b.redeem("POST", "send-code", 204, step=step_id)
                sent = b.sent_code(address)
                bad = "000000" if sent != "000000" else "000001"
                for _ in range(times):
                    check(code_of(b.redeem("POST", "verify-code", 400, step=step_id, code=bad)) == "CODE_WRONG", "wrong code")
                return b, step_id, sent, bad

            guess("boss@e2e.test", 3)
            check(yan_account()["wrong_codes"] == 3, f"{yan_account()}")
            # confirming one's own address gives no more attempts at the codes of others
            own, step_id, sent, _ = guess("yan@e2e.test", 0)
            own.redeem("POST", "verify-code", 204, step=step_id, code=sent)
            check(yan_account()["wrong_codes"] == 3, f"{yan_account()}")
            last, step_id, sent, bad = guess("chief@e2e.test", 1)
            error = last.redeem("POST", "verify-code", 403, step=step_id, code=bad)
            check(code_of(error) == "TOO_MANY_WRONG_CODES" and "account" in json.dumps(error), f"the fifth: {error}")
            check(code_of(last.redeem("POST", "verify-code", 403, step=step_id, code=sent)) == "ACCOUNT_BLOCKED", "right code")
            check(code_of(own.redeem("POST", "start", 403, blueprint="it")) == "ACCOUNT_BLOCKED", "a browser that was ready")
            check("any more" in Browser(https).sign_in(yan("yan@e2e.test"), "Work / SSO")["error"], "signs in again")
            blocked = yan_account()
            check((blocked["blocked"], blocked["wrong_codes"]) == (True, 5), f"{blocked}")
            admin("POST", f"accounts/{blocked['id']}/unblock", 204)
            check((yan_account()["blocked"], yan_account()["wrong_codes"]) == (False, 0), f"{yan_account()}")
            offer = own.redeem("GET", "session")["offers"][0]
            check((offer["steps"], offer["problem"]) == ([], None), f"unblocked: {offer}")

        def invite(blueprint_: str, cert=adm, expect: int = 200, **body):
            return admin("POST", f"invitations/{blueprint_}", expect, cert, **body)

        def to_email(address: str) -> dict:
            return {"subject_mode": "SIMPLE_EMAIL", "req_simple_email": {"name": address}}

        def named(name: str) -> dict:
            return {"subject_mode": "DEFAULT", "req_default": {"subject_common_name": name, "subject_alt_names": [f"dns:{name}"]}}

        with step("access: services behind the reverse proxy: settings"):
            tls = {"hostname": SERVICE_TLS_HOST, "upstream": mock, "upstream_ca": open(root).read()}
            plain = {"hostname": SERVICE_HOST, "upstream": "http://echo_service:8000", "send_identity": True}
            for wrong in ({"hostname": ACCESS_HOST}, {"hostname": ACCESS_ADMIN_HOST}, {"upstream": f"https://{ACCESS_ADMIN_HOST}"},
                          {"upstream": "http://caddy-admin:443"}, {"hostname": "*.e2e.test"}, {"hostname": "grafana"}, {"hostname": "10.0.0.1"},
                          {"hostname": "a.test {\n}"}, {"hostname": "a.test/x"}, {"upstream": "http://webapp:8080"}, {"upstream": "http://dmz:8080"}, {"upstream": "https://caddy-portal"},
                          {"upstream": "https://ca:9000"}, {"upstream": "http://localhost:2019"}, {"upstream": "http://127.0.0.1:80"},
                          {"upstream": "http://127.1"}, {"upstream": "http://0x7f000001"}, {"upstream": "http://[::1]:80"},
                          {"upstream": "http://[::ffff:127.0.0.1]"}, {"upstream": "http://0.0.0.0"}, {"upstream": "http://169.254.169.254"},
                          {"upstream": "http://10.0.0.1/path"}, {"upstream": "http://u@10.0.0.1"}, {"upstream": "unix//run/x.sock"},
                          {"upstream": "http://a {env.X}"}, {"upstream": "http://10.0.0.1:99999"}, {"upstream_host": "a b"},
                          {"upstream_host": "{env.PROXY_AUTH_TOKEN}"}, {"upstream_ca": "x"}, {"upstream_ca": tls["upstream_ca"]},
                          {"collaborators": ["*@e2e.test"]}, {"provisioners": []}, {"unknown": 1}):
                admin("POST", "services", 422, name="x", **{**plain, **wrong})
            for wrong in ([{}], [{"identities": ["*"]}], [{"identities": ["a*@e2e.test"]}], [{"identities": ["*@*.test"]}], [{"x": ["y"]}]):
                admin("POST", "access-groups", 422, name="x", rules=wrong)
            admin("POST", "access-groups", 422, name="a,b", rules=[])
            admin("POST", "access-groups", 400, name="x", rules=[{"blueprints": ["missing"]}])
            admin("POST", "access-groups", 400, name="x", rules=[{"identity_providers": ["missing"]}])
            admin("POST", "services", 400, name="x", **plain, groups=["missing"])

            admin("POST", "blueprints", 201, name="staff", **blueprint)
            # with an O and OU, from another provisioner
            admin("POST", "step-ca/provisioners", 201, name="partners", type="JWK", register_in_tinypki=True,
                  key={"mode": "generate", "password": "e2e-password"}, claims={"x509": {"max": "8760h"}})
            admin("PUT", "step-ca/provisioners/partners", name="partners", claims={"x509": {"max": "8760h"}}, x509_simple={
                "usages": ["client"], "organization": "Partner", "organizational_unit": "Sales", "crl_url": None})
            admin("POST", "blueprints", 201, name="partners", **{**blueprint, "provisioner_name": "partners"})

            def person(name: str, blueprint_: str = "staff", cn: str | None = None) -> tuple[str, str]:
                cn = cn or name
                code = admin("POST", f"invitations/{blueprint_}", subject_mode="DEFAULT", req_default={
                    "subject_common_name": cn, "subject_alt_names": [f"email:{name}@staff.test"]})["redeem_code"]
                return redeem_client_side(https, workdir, code, f"svc-{name}", f"/CN={cn}", f"email:{name}@staff.test")

            janusz, grazyna, partner = person("janusz"), person("grazyna", cn="Grażyna"), person("partner", "partners")
            # a username that is somebody else's address
            browser = Browser(https)
            browser.sign_in({**gh_user(40, "mallory", "staff"), "user": {"id": 40, "login": "boss@staff.test"}}, "GitHub")
            mallory = browser.collect(workdir, "mallory", "/CN=boss@staff.test", "email:mallory@e2e.test", blueprint="members")
            ann_cert, zoe_cert = ((os.path.join(workdir, f"{n}.pem"), os.path.join(workdir, f"{n}.key")) for n in ("ann1", "zoe"))
            run(["docker", "run", "-d", "--name", ECHO, "--network", f"{ACCESS_PROJECT}_default", "--network-alias", "echo_service",
                 "-v", f"{os.path.join(ROOT, 'tests', 'e2e', 'echo_service.py')}:/echo.py:ro", f"ghcr.io/tinypki/tinypki:{tag}",
                 "python3", "/echo.py"])

            admin("POST", "access-groups", 201, name="staff", rules=[{"blueprints": ["staff"], "identities": ["*@staff.test"]}])
            admin("POST", "access-groups", 201, name="address", rules=[{"identities": ["*@staff.test"]}])
            admin("POST", "access-groups", 201, name="github", rules=[{"identity_providers": ["GitHub"]}])
            admin("POST", "access-groups", 201, name="sales", rules=[{"organizations": ["Partner"], "organizational_units": ["Sales"]}])
            admin("POST", "access-groups", 201, name="not-both", rules=[{"organizations": ["Partner"], "blueprints": ["staff"]}])
            created = admin("POST", "services", 201, name="Grafana / main", **plain, collaborators=["Janusz@staff.test", "janusz@staff.test"])
            check((created["url"], created["collaborators"], created["problem"], created["foreign_requests"]) ==
                  (f"https://{SERVICE_HOST}:{ACCESS_SERVICES_PORT}", ["janusz@staff.test"], None, False), f"{created}")
            admin("POST", "services", 409, name="Other", **plain)
            admin("POST", "services", 409, name="Grafana / main", **{**plain, "hostname": "other.e2e.test"})
            service = Http(created["url"], https.cafile)

            def reachable(http: Http) -> bool:
                try:
                    return bool(http.request("GET", "/", cert=adm))
                except (urllib.error.URLError, OSError):
                    return False

            wait_until(lambda: reachable(service), "the service's certificate", timeout=60)

            # only the services' switch is on here
            for site, expected in ((Http(https.base, https.cafile), None), (https.panel, None), (service, "max-age=31536000")):
                headers = site.request("GET", "/", cert=adm)[2]
                check(headers.get("Strict-Transport-Security") == expected, f"HSTS of {site.base}: {headers}")

            def allow(**settings) -> None:
                admin("PUT", "services/Grafana%20%2F%20main", **{**plain, **settings})

            def status_of(cert, http: Http = service) -> int:
                return http.request("GET", "/", cert=cert)[0]

        with step("access: services behind the reverse proxy: who gets in"):
            page = {"Accept": "text/html"}
            check(no_answer(service), "nothing is said without a certificate")
            check(no_answer(service, "/any/path"), "nothing is said without a certificate, wherever")
            check(no_answer(service, hostname="other.e2e.test"), "other hostnames are no different")
            # with a certificate, but for another hostname in TLS or in HTTP
            for base, host in ((f"https://{ACCESS_HOST}:{ACCESS_SERVICES_PORT}", None), (service.base, ACCESS_HOST)):
                try:
                    status = Http(base, None).request("GET", "/public/healthz", cert=janusz, headers={"Host": host} if host else {})[0]
                except OSError:
                    status = None
                check(status in (None, 421), f"{base}, Host: {host}: {status}")
            # the portal's address doesn't know the services
            status, content, _ = Http(https.base, https.cafile).request("GET", "/", cert=janusz, headers={"Host": SERVICE_HOST})
            check(status == 421, f"a service at the portal: {status} {content[:200]!r}")
            status, content, _ = service.request("GET", "/", cert=grazyna, headers=page)
            check(status == 403 and b"Hello <strong>grazyna@staff.test</strong>" in content and b"Grafana / main" in content, f"{content}")
            check([status_of(c) for c in (janusz, adm, ann_cert, zoe_cert, partner)] == [200, 403, 403, 403, 403], "by name")

            # a Common Name gives access to nothing, whatever it looks like: usernames and full names are often their owner's choice
            check(admin("GET", f"x509/certs/{serial_of(mallory[0])}")["subject_name"] == "CN=boss@staff.test", "mallory's name")
            allow(collaborators=["grażyna", "boss@staff.test"])
            check([status_of(c) for c in (grazyna, mallory)] == [403, 403], "a collaborator's Common Name")
            out = dc("exec", "-T", "webapp", "python", "-m", "app.cli", "doctor", check_rc=False).stdout
            check("Name 'grażyna'" in out and "Name '*@staff.test'" in out, out)
            allow(groups=["address"])
            check([status_of(c) for c in (janusz, grazyna, mallory)] == [200, 200, 403], "a group's e-mail domain")
            allow(groups=["github"])
            got = service.json("GET", "/", cert=mallory)["headers"]
            check((got["remote-user"], got["remote-email"], got["remote-name"])
                  == ("mallory@e2e.test", "mallory@e2e.test", "boss@staff.test"), f"{got}")
            admin("POST", "x509/revoke", serial_no=serial_of(mallory[0]), reason="superseded")

            allow(groups=["staff", "github"])
            admin("DELETE", "access-groups/address", 204)
            check([status_of(c) for c in (janusz, grazyna, adm, ann_cert, zoe_cert, partner)] == [200, 200, 403, 200, 403, 403], "groups")
            allow(groups=["sales", "not-both"], collaborators=["partner@staff.test"])
            check([status_of(c) for c in (janusz, partner)] == [403, 403], "a provisioner that isn't trusted, whatever the name")
            allow(groups=["sales", "not-both"], provisioners=["partners"])
            check([status_of(c) for c in (janusz, partner)] == [403, 200], "O and OU, from a trusted provisioner")
            allow()
            check(status_of(janusz) == 403, "nobody")

        with step("access: a flood of requests to the portal doesn't stop the services"):
            allow(groups=["staff"])
            with ThreadPoolExecutor(1) as pool:
                flood = pool.submit(dc, "exec", "-T", "-w", "/webapp", "webapp", "python3", "-c", FLOOD, "6", timeout=120)
                times = []
                while not flood.done():
                    started_at = time.monotonic()
                    # janusz's access is remembered for a few seconds, a refusal never is
                    for cert, expected in ((janusz, 200), (ann_cert, 403)):
                        check(status_of(cert) == expected, "a service during the flood")
                    times.append(time.monotonic() - started_at)
                answers = json.loads(flood.result().stdout)
            log(f"    {len(times)} pairs of requests to a service, the slowest took {max(times):.2f} s; answers of the portal: {answers}")
            check(max(times) < 5, "services are slow during the flood")
            # what's too much is refused, everything else is answered
            check(set(answers) == {"200", "401", "403", "503"}, f"answers of the portal: {answers}")
            check(https.request("GET", "/public/api/redeem/providers")[0] == 200, "the portal afterwards")

        with step("access: services behind the reverse proxy: what the service gets"):
            allow(groups=["staff"], collaborators=["janusz@staff.test"])
            spoofed = {"Remote-User": "root", "Remote_User": "root", "Remote-Groups": "admins", "remote_groups": "admins",
                       "Remote-Email": "root@e2e.test", "Remote_Email": "root", "Remote_Name": "root", "X-TinyPKI-Proxy": "x",
                       "Remote.User": "root"}
            # what a service could believe because it's behind a reverse proxy
            untrusted = ["Forwarded", "X-Forwarded-Uri", "X-Forwarded-Prefix", "X-Forwarded-User", "X-Forwarded-Client-Cert", "X-Real-IP",
                         "X_Real_IP", "X-Client-IP", "True-Client-IP", "X-Original-URL", "X-Rewrite-URL", "X-Remote-User", "X-WebAuth-User",
                         "X-Auth-Request-Email", "X-User", "X-User-Email", "X-Username", "X-Email", "X-Auth-User", "Http-Remote-User",
                         "Tailscale-User-Login", "Cf-Access-Authenticated-User-Email", "X-Goog-Authenticated-User-Email",
                         "X-SSL-Client-Verify", "SSL-Client-Cert", "Client-Cert", "X-Scheme", "Proxy"]
            got = service.json("POST", "/api/x?a=%2F&b=1", cert=janusz, body={"a": 1}, headers=spoofed)
            check((got["method"], got["path"], got["body"]) == ("POST", "/api/x?a=%2F&b=1", '{"a": 1}'), f"{got}")
            seen = {k: v for k, v in got["headers"].items() if k.startswith("remote") or "tinypki" in k}
            check(seen == {"remote-user": "janusz@staff.test", "remote-name": "janusz", "remote-email": "janusz@staff.test",
                           "remote-groups": "staff"}, f"{seen}")
            check(got["headers"]["host"] == f"{SERVICE_HOST}:{ACCESS_SERVICES_PORT}", f"{got}")
            kept = {"X-Requested-With": "spoofed", "X-Auth-Token": "spoofed", "X-Client-Version": "spoofed", "Authorization": "spoofed"}
            got = service.json("GET", "/", cert=janusz, headers={**kept, **{name: "spoofed" for name in untrusted},
                                                                 "X-Forwarded-For": "6.6.6.6", "X-Forwarded-Host": "spoofed",
                                                                 "X-Forwarded-Proto": "http"})["headers"]
            check({k for k, v in got.items() if "spoofed" in v} == {k.lower() for k in kept}, f"headers of the client's: {got}")
            check("6.6.6.6" not in got["x-forwarded-for"] and got["x-forwarded-proto"] == "https", f"{got}")
            # Over IPv6 all the way. From this machine, Docker always shows its own address, but without IPv6 it would be an IPv4 one
            addresses = [ipaddress.ip_address(c["Gateway"]) for c in json.loads(
                run(["docker", "network", "inspect", f"{ACCESS_PROJECT}_edge"]).stdout)[0]["IPAM"]["Config"]]
            ipv6 = next(str(a) for a in addresses if a.version == 6)
            context = ssl.create_default_context(cafile=https.cafile)
            context.load_cert_chain(*janusz)
            with socket.create_connection((ipv6, ACCESS_SERVICES_PORT), timeout=20) as sock:
                with context.wrap_socket(sock, server_hostname=SERVICE_HOST) as conn:
                    conn.sendall(f"GET / HTTP/1.1\r\nHost: {SERVICE_HOST}:{ACCESS_SERVICES_PORT}\r\nConnection: close\r\n\r\n".encode())
                    got = json.loads(conn.makefile("rb").read().partition(b"\r\n\r\n")[2])["headers"]
            check(ipaddress.ip_address(got["x-forwarded-for"]).version == 6, f"over IPv6: {got}")
            # "Connection" names headers that a proxy must not pass on
            for value in ("close, Remote-User, Remote-Groups", "remote-user", "keep-alive, X-Forwarded-For, Remote-Email, Remote-Name"):
                # urllib would replace it
                ctx = ssl.create_default_context(cafile=https.cafile)
                ctx.load_cert_chain(*janusz)
                conn = http.client.HTTPSConnection(SERVICE_HOST, ACCESS_SERVICES_PORT, context=ctx, timeout=20)
                conn.request("GET", "/", headers={"Connection": value})
                got = json.loads(conn.getresponse().read())["headers"]
                conn.close()
                check({k: v for k, v in got.items() if k.startswith("remote")} == seen and got.get("x-forwarded-for"),
                      f"Connection: {value}: {got}")
            got = service.json("GET", "/", cert=grazyna)["headers"]
            check((got["remote-user"], got["remote-name"]) == ("grazyna@staff.test", "Grażyna"), f"{got}")
            allow(groups=["staff"], send_identity=False, upstream_host="echo.lan")
            got = wait_until(lambda: (lambda h: h if h["host"] == "echo.lan" else None)(
                service.json("GET", "/", cert=janusz, headers=spoofed)["headers"]), "the new Host header", timeout=60)
            check(not [k for k in got if k.startswith("remote")], f"{got}")

            def web_socket(cert, lines: str = "Connection: Upgrade\r\nUpgrade: websocket", upgraded_to: str = "websocket") -> tuple[int, bytes]:
                ctx = ssl.create_default_context(cafile=https.cafile)
                ctx.load_cert_chain(*cert)
                with socket.create_connection((SERVICE_HOST, ACCESS_SERVICES_PORT), timeout=20) as sock:
                    with ctx.wrap_socket(sock, server_hostname=SERVICE_HOST) as conn:
                        conn.sendall(f"GET /ws HTTP/1.1\r\nHost: {SERVICE_HOST}:{ACCESS_SERVICES_PORT}\r\n{lines}\r\n\r\n".encode())
                        stream = conn.makefile("rb")
                        code = int(stream.readline().split()[1])
                        answer = b""
                        while line := stream.readline().strip():
                            answer += line.lower() + b"\n"
                        if code != 101:
                            return code, b""
                        check(f"upgrade: {upgraded_to}\n".encode() in answer, f"{lines!r}: {answer}")
                        conn.sendall(b"hello\n")
                        return code, stream.readline()

            check(web_socket(janusz) == (101, b"echo hello\n"), "WebSocket")
            check(web_socket(partner)[0] == 403, "WebSocket without access")
            # any other protocol could carry requests that nobody checks, with a Remote-User of the client's
            for lines in ("Upgrade: h2c", "Upgrade: h2c\r\nUpgrade: websocket", "Upgrade: websocket, h2c"):
                code = web_socket(janusz, f"Connection: Upgrade\r\n{lines}", upgraded_to="websocket")[0]
                check(code == (101 if lines.count("Upgrade:") == 2 else 200), f"{lines!r}: {code}")

            # other websites can make requests with somebody's certificate, but not change anything
            own = f"https://{SERVICE_HOST}:{ACCESS_SERVICES_PORT}"
            for headers, foreign in (({"Origin": own}, False), ({"Sec-Fetch-Site": "same-origin", "Origin": "null"}, False),
                                     ({"Sec-Fetch-Site": "none"}, False), ({"Origin": "https://evil.test"}, True),
                                     ({"Origin": "null"}, True), ({"Origin": f"https://{SERVICE_HOST}"}, True), ({"Origin": f"{own}.evil.test"}, True),
                                     ({"Origin": own.replace("https", "http")}, True), ({"Sec-Fetch-Site": "same-site", "Origin": own}, True),
                                     ({"Sec-Fetch-Site": "cross-site"}, True)):
                codes = [service.request(method, "/", cert=janusz, headers=headers)[0] for method in ("GET", "POST", "PUT")]
                codes.append(web_socket(janusz, "\r\n".join(["Connection: Upgrade", "Upgrade: WebSocket",
                                                             *(f"{k}: {v}" for k, v in headers.items())]))[0])
                check(codes == ([200, 403, 403, 403] if foreign else [200, 200, 200, 101]), f"{headers}: {codes}")
            allow(groups=["staff"], foreign_requests=True)
            wait_until(lambda: service.request("POST", "/", cert=janusz, headers={"Origin": "https://evil.test"})[0] == 200,
                       "requests from other websites to be accepted", timeout=60)
            check(web_socket(janusz, "Connection: Upgrade\r\nUpgrade: websocket\r\nOrigin: https://evil.test")[0] == 101, "WebSocket")

            # a certificate issued by TinyPKI, and an upstream with TLS
            tls_service = Http(admin("POST", "services", 201, name="Wiki", **tls, groups=["staff"])["url"], https.cafile)
            wait_until(lambda: b"keys" in tls_service.request("GET", "/oidc/jwks", cert=janusz)[1], "the mock behind TLS", timeout=60)
            openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=Other",
                    "-keyout", os.path.join(workdir, "other.key"), "-out", os.path.join(workdir, "other.pem"))
            admin("PUT", "services/Wiki", **{**tls, "upstream_ca": open(os.path.join(workdir, "other.pem")).read()}, groups=["staff"])
            wait_until(lambda: status_of(janusz, tls_service) == 502, "an unknown CA to be refused", timeout=60)

            # one service's connection isn't good for another one's hostname, whoever it belongs to
            check(tls_service.request("GET", "/", cert=janusz, headers={"Host": SERVICE_HOST})[0] == 421, "Host of another service")
            check_gateway(dc)
            # other spellings are removed by the reverse proxy; the DMZ would refuse them (its own tests)
            for name in ("Remote.User", "remote.groups", "REMOTE_USER", "X_TinyPKI_Proxy"):
                status, content, _ = service.request("GET", "/", cert=janusz, headers={name: "spoofed"})
                check(status == 400 or b"spoofed" not in content, f"{name} from outside: {status} {content[:500]!r}")
            # over plain HTTP, only the public CA's question is passed on, and only while a reverse proxy waits for it
            for name in (SERVICE_HOST, ACCESS_HOST, "other.e2e.test"):
                for path in ("/", "/a?b=1", "/.well-known/acme-challenge/x", "/.well-known/acme-challenge/../../"):
                    check(redirected(Http(f"http://{ACCESS_HOST}:{ACCESS_HTTP_PORT}", None), path, ACCESS_SERVICES_PORT, name),
                          f"plain HTTP: {name}, {path}")
            # asking is only for the reverse proxy
            path = f"/internal/gateway/authorize?hostname={SERVICE_HOST}"
            status, content, _ = https.request("GET", path, cert=janusz)
            check(status == 404, f"at the portal: {status} {content[:200]!r}")
            probe = dc("exec", "-T", "webapp", "python3", "-c", "import http.client\nc = http.client.HTTPConnection('127.0.0.1', 8080)\n"
                       f"c.request('GET', '{path}')\nprint(c.getresponse().status)").stdout.strip()
            check(probe == "401", f"without the token: {probe}")

        with step("access: services behind the reverse proxy: the panel, revocation, leftovers"):
            me = https.json("GET", "/api/me", cert=janusz)
            check([s["name"] for s in me["services"]] == ["Grafana / main", "Wiki"] and me["role"] is None, f"{me}")
            check(me["version"] is None, "TinyPKI's version is only for the panel's users")
            check(https.json("GET", "/api/me", cert=partner)["services"] == [], "nothing for others")
            check(https.request("GET", "/api/services", cert=janusz)[0] in (401, 403), "only for administrators")
            access = {s["service"]: s for s in admin("GET", f"x509/certs/{serial_of(janusz[0])}/services")["services"]}
            check(access["Wiki"]["allowed"] and access["Wiki"]["groups"] == ["staff"], f"{access}")
            access = admin("GET", f"x509/certs/{serial_of(partner[0])}/services")["services"]
            check([(s["allowed"], s["trusted_provisioner"]) for s in access] == [(False, False)] * 2, f"{access}")
            admin("GET", "x509/certs/1/services", 404)

            check(status_of(janusz) == 200, "before revoking")
            admin("POST", "x509/revoke", serial_no=serial_of(janusz[0]), reason="superseded")
            check(status_of(janusz) == 401 and status_of(grazyna) == 200, "revoked")
            admin("DELETE", "access-groups/staff", 400)
            admin("DELETE", "blueprints/staff", 400)
            admin("DELETE", "identity-providers/GitHub", 400)
            out = dc("exec", "-T", "webapp", "python", "-m", "app.cli", "doctor", check_rc=False).stdout
            check("2 published through the reverse proxy" in out, out)
            allow(groups=["staff"], enabled=False)
            wait_until(lambda: not reachable(service), "Caddy to stop serving it", timeout=60)

            # nobody gets in while TinyPKI doesn't answer, and Caddy also starts with services it can't use
            dc("stop", "webapp")
            check(status_of(grazyna, tls_service) in (502, 503), "TinyPKI is down")
            # the reverse proxies log requests that nothing answers
            dc("stop", "dmz")
            unused = "code=unused-code-1&state=unused-state-1"
            check(https.request("GET", f"/public/api/redeem/callback?{unused}&iss=x")[0] in (502, 503), "the DMZ is down")
            check(https.request("GET", f"/api/identity-provider-test/callback?{unused}", cert=adm)[0] in (502, 503), "the webapp is down")
            for name, path in (("caddy-portal", "/public/api/redeem/callback"), ("caddy-admin", "/api/identity-provider-test/callback")):
                wait_until(lambda: path in dc.logs(name), f"{name} to log the request", timeout=20, interval=0.5)
            # with what providers send browsers back with, somebody signs in
            check(len(Browser.answers) > 20, f"answers of providers: {len(Browser.answers)}")
            for name in ("webapp", "dmz", "caddy-portal", "caddy-admin", "gateway"):
                logs = dc.logs(name)
                leaked = [v for v in (*Browser.answers, "unused-code-1", "unused-state-1") if v in logs]
                check(not leaked, f"{name}: {len(leaked)} answers of providers are in its log, e.g. {leaked[:1]}")
            logs = dc.logs("webapp")
            check("/public/api/redeem/callback" in logs and "/sign-in?provider=" in logs, "other addresses are logged completely")
            dc("start", "dmz", "webapp")
            wait_until(lambda: https.request("GET", "/public/healthz")[0] == 200, "the webapp", interval=0.5)
            dc("exec", "-T", "webapp", "sh", "-c", "echo 'broken {' > /run/tinypki/gateway/gateway.caddy")
            dc("restart", "gateway")
            wait_until(lambda: "starting without them" in dc.logs("gateway"), "Caddy's log", timeout=60)
            check(https.request("GET", "/public/healthz")[0] == 200, "the portal doesn't depend on it")
            for name in ("Grafana%20%2F%20main", "Wiki"):
                admin("DELETE", f"services/{name}", 204)
            files = dc("exec", "-T", "webapp", "sh", "-c", "ls /run/tinypki/gateway; cat /run/tinypki/gateway/gateway.caddy").stdout
            check("service-" not in files and "{" not in files, f"leftovers: {files}")
            for name in ("staff", "github", "sales", "not-both"):
                admin("DELETE", f"access-groups/{name}", 204)
            # after starting without the services, they come back once they work
            admin("POST", "services", 201, name="Again", **plain, collaborators=["grazyna@staff.test"])
            wait_until(lambda: status_of(grazyna) == 200, "a service after the failure", timeout=60)
            admin("DELETE", "services/Again", 204)

        with step("access: invitations with additional verification"):
            check(admin("GET", "invitation-options") == {"identity_providers": ["GitHub", "Work / SSO"],
                                                         "disabled_identity_providers": [], "email": True, "phone": True}, "options")
            for wrong, expect in (({"verify_phone": "123456789"}, 422), ({"verify_email": "nobody"}, 422),
                                  ({"sign_in": {"provider": "missing"}}, 400),
                                  ({"sign_in": {"provider": "GitHub", "username": "a", "email": "a@e2e.test"}}, 422)):
                invite("guests", expect=expect, **to_email("eve@e2e.test"), **wrong)
            inv = invite("guests", **to_email("eve@e2e.test"), verify_email="Eve@e2e.test", verify_phone="+48 123-456-789",
                         sign_in={"provider": "GitHub", "username": "Eve"})
            browser = Browser(https)
            init = browser.redeem("POST", "init", redeem_code=inv["redeem_code"])
            check(init["token"] is None and init["requirements"] is None, f"the code alone isn't enough: {init}")
            check([s["type"] for s in init["steps"]] == ["SIGN_IN", "EMAIL", "PHONE"], f"{init}")
            check("eve" not in json.dumps(init) and "456" not in json.dumps(init), f"addresses must not be shown: {init}")
            check(code_of(browser.redeem("POST", "start", 403)) == "STEPS_MISSING", "nothing done yet")
            browser.redeem("POST", "send-code", 404, step=init["steps"][2]["id"])  # signing in comes first
            session = browser.sign_in(gh_user(5, "mallory"))
            check("mallory" in session["error"] and session["account"] is None, f"another account: {session}")
            session = browser.sign_in(gh_user(6, "eve"))
            # GitHub vouches for the address
            check(session["error"] is None and [s["type"] for s in session["steps"]] == ["PHONE"], f"{session}")
            check(session["steps"][0]["hint"] == "+48 ••• 789", f"{session}")
            browser.confirm(session["steps"][0], "+48123456789")
            # what this browser has proven doesn't count for another one with the same code
            thief = Browser(https)
            check(len(thief.redeem("POST", "init", redeem_code=inv["redeem_code"])["steps"]) == 3, "another browser")
            eve = browser.collect(workdir, "eve", "/", "email:eve@e2e.test")
            check(not thief.redeem("GET", "session")["active"], "redeemed in the meantime")
            listed = {i["id"]: i for i in admin("GET", "invitations")["invitations"]}[inv["id"]]
            check((listed["created_by"], listed["account"], listed["verify_phone"], listed["self_service"])
                  == ("tinyadmin", "eve (GitHub)", "+48123456789", False), f"{listed}")

            # by the account's address, which the provider doesn't vouch for
            inv = invite("guests", **to_email("kim@e2e.test"), sign_in={"provider": "GitHub", "email": "kim@e2e.test"})
            browser = Browser(https)
            browser.redeem("POST", "init", redeem_code=inv["redeem_code"])
            check(browser.sign_in(gh_user(7, "joe"))["error"], "another address")
            session = browser.sign_in(gh_user(8, "kim", verified=False))
            check([s["type"] for s in session["steps"]] == ["EMAIL"], f"unverified address: {session}")
            browser.confirm(session["steps"][0], "kim@e2e.test")
            check(browser.redeem("GET", "session")["steps"] == [], "verified")
            # deleting the invitation ends it
            admin("DELETE", f"invitations/{inv['id']}", 204)
            browser.redeem("POST", "start", 403)

            # wrong codes count for the invitation, whichever code and browser they are entered for
            inv = invite("guests", **to_email("guess@e2e.test"), verify_email="guess@e2e.test", verify_phone="+48 500 600 700")
            browsers = [Browser(https), Browser(https)]
            for browser, (number, to) in zip(browsers, enumerate(("guess@e2e.test", "+48500600700"))):
                id_ = browser.redeem("POST", "init", redeem_code=inv["redeem_code"])["steps"][number]["id"]
                browser.redeem("POST", "send-code", 204, step=id_)
                right = browser.sent_code(to)
                wrong = "000000" if right != "000000" else "000001"
                for _ in range(2):
                    check(code_of(browser.redeem("POST", "verify-code", 400, step=id_, code=wrong)) == "CODE_WRONG", "wrong code")
            check(code_of(browser.redeem("POST", "verify-code", 403, step=id_, code=wrong)) == "TOO_MANY_WRONG_CODES", "the fifth")
            check(code_of(browser.redeem("POST", "verify-code", 403, step=id_, code=right)) == "REDEEM_CODE_EXPIRED", "right code")
            check(code_of(Browser(https).redeem("POST", "init", 403, redeem_code=inv["redeem_code"])) == "REDEEM_CODE_EXPIRED",
                  "the invitation code")
            listed = {i["id"]: i for i in admin("GET", "invitations")["invitations"]}[inv["id"]]
            check(listed["status"] == "EXCEPTION" and "wrong one-time codes" in listed["error_message"], f"{listed}")

            # a message that can't be sent doesn't use up the next attempt
            inv = invite("guests", **to_email("sms@e2e.test"), verify_phone="+15005550001")
            browser = Browser(https)
            id_ = browser.redeem("POST", "init", redeem_code=inv["redeem_code"])["steps"][0]["id"]
            for _ in range(2):
                check(code_of(browser.redeem("POST", "send-code", 502, step=id_)) == "MESSAGE_NOT_SENT", "Twilio's error")

        with step("access: operators"):
            check(code_of(admin("PUT", "admins/tinyadmin/role", 400, role="OPERATOR")) == "LAST_ADMIN", "last administrator")
            inv = invite("operators", **named("olga"))
            check(inv["grants_role"] == "OPERATOR", f"{inv}")
            check("another role" in invite("admin", expect=409, **named("olga"))["detail"], "other role")
            olga = redeem_client_side(https, workdir, inv["redeem_code"], "olga", "/CN=olga", "DNS:olga")
            check(https.json("GET", "/api/me", cert=olga)["role"] == "OPERATOR", "role")

            for path in ("x509/certs", f"x509/certs/{serial_of(adm[0])}", "x509/authorities", "invitations", "accounts", "index/status"):
                admin("GET", path, cert=olga)
            check([b["name"] for b in admin("GET", "blueprints", cert=olga)["blueprints"]] == ["guests"], "blueprints")
            for path in ("admins", "provisioners", "identity-providers", "identity-provider-test", "key-algorithms", "step-ca",
                         "step-ca/crl", "step-ca/provisioners", "step-ca/policy", "step-ca/admins"):
                status, content, _ = https.request("GET", f"/api/{path}", cert=olga)
                check(status in (403, 404) and (status == 404 or b"ADMIN_ROLE_REQUIRED" in content), f"{path}: {status}")
            admin("PUT", "admins/olga/role", 403, olga, role="ADMIN")
            admin("POST", "blueprints", 403, olga, name="mine", **blueprint)
            admin("DELETE", "blueprints/guests", 403, olga)
            check("Operators" in invite("members", olga, 403, **named("x.lan"))["detail"], "blueprint not for operators")
            invite("admin", olga, 403, **named("olga2"))
            invite("operators", olga, 403, **named("olga2"))
            inv = invite("guests", olga, **to_email("fay@e2e.test"))
            fay = redeem_client_side(https, workdir, inv["redeem_code"], "fay", "/", "email:fay@e2e.test")
            pending = invite("admin", **named("second"))["id"]
            check("panel" in admin("DELETE", f"invitations/{pending}", 403, olga)["detail"], "panel invitation")
            admin("DELETE", f"invitations/{invite('guests', olga, **to_email('gus@e2e.test'))['id']}", 204, olga)

            def revoke(cert, who, expect: int = 200):
                return admin("POST", "x509/revoke", expect, who, serial_no=serial_of(cert[0]), reason="superseded")

            for protected in (adm, olga):
                check(code_of(revoke(protected, olga, 403)) == "PANEL_USER_PROTECTED", "panel user's certificate")
            revoke(fay, olga)

        with step("access: blocking an account revokes its certificates"):
            accounts = {(a["provider_name"], a["username"], a["subject"]): a for a in admin("GET", "accounts", cert=olga)["accounts"]}
            ann_account = accounts["GitHub", "ann", "1"]
            check(len(ann_account["valid_certificates"]) == 2, f"{ann_account}")
            check([a["username"] for a in admin("GET", "accounts?search=EVE@")["accounts"]] == ["eve"], "search")
            ready = Browser(https)
            ready.sign_in(ann, "GitHub")
            admin("POST", f"accounts/{ann_account['id']}/block", 204, olga)
            check(admin("GET", "accounts?search=ann@")["accounts"][0]["valid_certificates"] == [], "revoked")
            status, content, _ = https.request("GET", "/api/me", cert=cert)
            check(status == 401 and b"CLIENT_CERT_REVOKED" in content, f"revoked certificate: {status} {content[:200]!r}")
            check(code_of(ready.redeem("POST", "start", 403, blueprint="members")) == "ACCOUNT_BLOCKED", "signed in before")
            check("any more" in Browser(https).sign_in(ann, "GitHub")["error"], "signs in again")
            admin("POST", f"accounts/{ann_account['id']}/unblock", 204, olga)
            check(ready.sign_in(ann, "GitHub")["offers"][0]["problem"] is None, "unblocked")
            # between signing in and getting the certificate
            init = ready.redeem("POST", "start", blueprint="members")
            admin("POST", f"accounts/{ann_account['id']}/block", 204, olga)
            _, csr = new_csr(workdir, "late", "/CN=ann", "email:ann@e2e.test")
            check(ready.request("POST", "/public/api/redeem/client-side",
                                body={"token": init["token"], "csr": open(csr).read()})[0] == 403, "blocked in the meantime")
            check(serial_of(eve[0]) in next(a for a in admin("GET", "accounts")["accounts"]
                                            if a["username"] == "eve")["valid_certificates"], "others keep theirs")

            admin("PUT", "admins/olga/role", 204, role="ADMIN")
            admin("GET", "admins", cert=olga)
            admin("PUT", "admins/olga/role", 204, role="OPERATOR")
            admin("GET", "admins", 403, olga)

        with step("access: deleting identity providers ends access through them"):
            def certificates(username: str) -> list[str]:
                return next(a for a in admin("GET", "accounts")["accounts"] if a["username"] == username)["valid_certificates"]

            def self_service_of(name: str):
                return next(b for b in admin("GET", "blueprints")["blueprints"] if b["name"] == name)["self_service"]

            path = "identity-providers/Work%20%2F%20SSO"
            zoe_browser = Browser(https)
            zoe_browser.sign_in(zoe, "Work / SSO")
            check(admin("GET", f"{path}/usage") == {"blueprints": ["it"], "pending_invitations": 0, "valid_certificates": 1,
                                                    "panel_certificates": 0}, "usage")
            admin("DELETE", path, 204)
            check(self_service_of("it") is None and self_service_of("members"), "only this provider's blueprint")
            check(len(certificates("zoe")) == 1, "certificates stay valid")
            zoe_browser.redeem("POST", "start", 403, blueprint="it")

            # a panel user's certificate, a certificate about to be issued, and an invitation that is half-way redeemed
            inv = invite("operators", **named("otto"), sign_in={"provider": "GitHub", "username": "otto"})
            browser = Browser(https)
            browser.redeem("POST", "init", redeem_code=inv["redeem_code"])
            browser.sign_in(gh_user(9, "otto"))
            otto = browser.collect(workdir, "otto", "/CN=otto", "DNS:otto")
            late, half = Browser(https), Browser(https)
            late.sign_in(gh_user(10, "lea", "staff"), "GitHub")
            init = late.redeem("POST", "start", blueprint="members")
            half.redeem("POST", "init", redeem_code=invite("guests", **to_email("hal@e2e.test"), sign_in={
                "provider": "GitHub", "username": "hal"})["redeem_code"])
            check(half.sign_in(gh_user(11, "hal"))["error"] is None, "signed in")
            usage = admin("GET", "identity-providers/GitHub/usage")
            check(usage == {"blueprints": ["members"], "pending_invitations": 1, "valid_certificates": 1,
                            "panel_certificates": 1}, f"{usage}")
            admin("DELETE", "identity-providers/GitHub?revoke_certificates=true", 204)
            check(self_service_of("members") is None and admin("GET", "identity-providers")["providers"] == [], "deleted")
            check(certificates("eve") == [] and len(certificates("otto")) == 1, "revoked, except for panel users")
            check(https.json("GET", "/api/me", cert=otto)["role"] == "OPERATOR", "panel user")
            _, csr = new_csr(workdir, "lea", "/CN=lea", "email:lea@e2e.test")
            check(late.request("POST", "/public/api/redeem/client-side",
                               body={"token": init["token"], "csr": open(csr).read()})[0] == 403, "about to be issued")
            half.redeem("POST", "start", 403)
            check(Browser(https).redeem("GET", "providers") == {"providers": [], "invitations": True}, "no self-service")
            admin("DELETE", "identity-providers/GitHub", 404)

        SWITCHES = ("DISABLE_INVITATIONS", "DISABLE_SELF_SERVICE", "DISABLE_GATEWAY", "REQUIRE_CODE")

        def switches(*on: str, sign_in: tuple[str, ...] = ("OIDC", "OAUTH")) -> None:
            """Restart the webapp with these switches on and the others off, and with signing in by these protocols."""
            dc.env.update({f"TINYPKI_{name}": "true" if name in on else "" for name in SWITCHES})
            dc.env.update({f"TINYPKI_ENABLE_{name}": "true" if name in sign_in else "" for name in ("OIDC", "OAUTH")})
            dc("up", "-d", "--no-deps", "--wait", "webapp")
            wait_until(lambda: https.request("GET", "/public/healthz")[0] == 200, "the webapp", interval=0.5)

        def refused(response: dict, reason: str = "FEATURE_DISABLED") -> None:
            check(code_of(response) == reason, f"expected {reason}: {response}")

        def issue(browser: Browser, init: dict, name: str, subject: str, san: str, expect: int = 200) -> dict:
            _, csr = new_csr(workdir, name, subject, san)
            return browser.redeem("POST", "client-side", expect, token=init["token"], csr=open(csr).read())

        with step("access: switches: OpenID Connect and OAuth 2.0"):
            admin("POST", "identity-providers", 201, name="Hub", **github)
            admin("POST", "identity-providers", 201, name="SSO", **oidc)
            hub = {**blueprint, "self_service": {**members, "provider": "Hub", "max_certificates": 9}}
            sso = {**blueprint, "self_service": {"provider": "SSO", "subject_alt_names": ["email:{email}"], "conditions": []}}
            admin("POST", "blueprints", 201, name="hub", **hub)
            admin("POST", "blueprints", 201, name="sso", **sso)
            check(admin("GET", "me")["disabled_features"] == [], "everything is on")

            def employee(n: int) -> dict:
                return {"sub": f"sw-{n}", "claims": {"preferred_username": f"sw{n}"},
                        "userinfo": {"email": f"sw{n}@e2e.test", "email_verified": True}}

            # half-way when the switch is thrown: signed in, and with a token that only needs a CSR
            half, late = Browser(https), Browser(https)
            half.sign_in(employee(1), "SSO")
            late.sign_in(employee(2), "SSO")
            token = late.redeem("POST", "start", blueprint="sso")

            switches(sign_in=("OAUTH",))
            check(admin("GET", "me")["disabled_features"] == ["OIDC"], "shown in the panel")
            check(Browser(https).redeem("GET", "providers") == {"providers": ["Hub"], "invitations": True}, "only OAuth 2.0")
            refused(Browser(https).redeem("GET", "sign-in?provider=SSO", 403))
            check(not half.redeem("GET", "session")["active"], "signed in before")
            refused(half.redeem("POST", "start", 403, blueprint="sso"))
            refused(issue(late, token, "sw2", "/", "email:sw2@e2e.test", 403))
            refused(admin("POST", "identity-providers/SSO/test", 403))
            refused(admin("PUT", "identity-providers/SSO", 403, **oidc))
            refused(admin("PUT", "identity-providers/Hub", 403, **oidc))
            refused(admin("POST", "identity-providers", 403, name="More", **oidc))
            refused(admin("POST", "blueprints", 403, name="more", **sso))
            admin("PUT", "blueprints/sso", **{**sso, "not_after": "20d"})  # what is there already may stay
            options = admin("GET", "invitation-options")
            check((options["identity_providers"], options["disabled_identity_providers"]) == (["Hub"], ["SSO"]), f"{options}")
            check(len(admin("GET", "identity-providers")["providers"]) == 2, "still listed")
            other = Browser(https)
            other.sign_in(gh_user(21, "sw21", "staff"), "Hub")
            other.collect(workdir, "sw21", "/CN=sw21", "email:sw21@e2e.test", blueprint="hub")

            late = Browser(https)
            late.sign_in(gh_user(22, "sw22", "staff"), "Hub")
            token = late.redeem("POST", "start", blueprint="hub")
            by_hub = invite("guests", **to_email("sw23@e2e.test"), sign_in={"provider": "Hub", "username": "sw23"})
            half = Browser(https)
            callback = half.to_provider(gh_user(24, "sw24", "staff"),
                                        half.request("GET", "/public/api/redeem/sign-in?provider=Hub")[2]["Location"])

            switches(sign_in=("OIDC",))
            check(Browser(https).redeem("GET", "providers") == {"providers": ["SSO"], "invitations": True}, "only OpenID Connect")
            refused(half.json("GET", callback, expect=403))
            refused(issue(late, token, "sw22", "/CN=sw22", "email:sw22@e2e.test", 403))
            refused(Browser(https).redeem("POST", "init", 403, redeem_code=by_hub["redeem_code"]))
            refused(admin("POST", "identity-providers/Hub/test", 403))
            other = Browser(https)
            other.sign_in(employee(3), "SSO")
            other.collect(workdir, "sw3", "/", "email:sw3@e2e.test", blueprint="sso")

        with step("access: switches: certificates without an invitation"):
            switches("DISABLE_SELF_SERVICE")
            check(Browser(https).redeem("GET", "providers") == {"providers": [], "invitations": True}, "no buttons")
            for provider in ("Hub", "SSO", "missing"):
                refused(Browser(https).redeem("GET", f"sign-in?provider={provider}", 403))
            refused(issue(late, token, "sw22", "/CN=sw22", "email:sw22@e2e.test", 403))
            refused(late.redeem("POST", "start", 403, blueprint="hub"))
            refused(admin("POST", "blueprints", 403, name="more", **hub))
            # signing in still counts in addition to an invitation
            other = Browser(https)
            other.redeem("POST", "init", redeem_code=by_hub["redeem_code"])
            check(other.sign_in(gh_user(23, "sw23"))["error"] is None, "signed in")
            other.collect(workdir, "sw23", "/", "email:sw23@e2e.test")

        with step("access: switches: invitations"):
            switches()
            opened, unused = (invite("guests", **to_email(f"{n}@e2e.test")) for n in ("opened", "unused"))
            guest = Browser(https)
            token = guest.redeem("POST", "init", redeem_code=opened["redeem_code"])
            switches("DISABLE_INVITATIONS")
            for code in (unused["redeem_code"], "AAAA-AAAA-AAAA-AAAA-AAAA"):
                refused(Browser(https).redeem("POST", "init", 403, redeem_code=code))
            refused(issue(guest, token, "opened", "/", "email:opened@e2e.test", 403))
            check("turned off" in json.dumps(invite("guests", expect=403, **to_email("no@e2e.test"))), "creating")
            admin("GET", "invitations")
            admin("DELETE", f"invitations/{unused['id']}", 204)
            out = dc("exec", "-T", "webapp", "python", "-m", "app.cli", "admin-link", "second", check_rc=False)
            check(out.returncode == 1 and "TINYPKI_DISABLE_INVITATIONS" in out.stderr, out.stdout + out.stderr)
            other = Browser(https)
            other.sign_in(employee(4), "SSO")
            other.collect(workdir, "sw4", "/", "email:sw4@e2e.test", blueprint="sso")

            switches("DISABLE_INVITATIONS", sign_in=())
            # correct requests, or the DMZ would refuse them first
            sent = {"token": "a.b.c.d.e"}
            step_ = {"step": "0" * 16}
            for method, path, body in (("POST", "init", {"redeem_code": "AAAA-AAAA-AAAA-AAAA-AAAA"}), ("POST", "start", {}),
                                       ("POST", "client-side", {**sent, "csr": open(new_csr(workdir, "off", "/", "DNS:off.test")[1]).read()}),
                                       ("POST", "server-side", sent), ("POST", "send-code", step_),
                                       ("POST", "verify-code", {**step_, "code": "000000"}), ("GET", "sign-in", {}), ("GET", "callback", {})):
                refused(Browser(https).redeem(method, path, 403, **body))
            check(Browser(https).redeem("GET", "providers") == {"providers": [], "invitations": False}, "nothing is left")

        with step("access: switches: services behind the reverse proxy"):
            switches()
            admin("POST", "services", 201, name="Kept", hostname=SERVICE_HOST, upstream="http://echo_service:8000",
                  collaborators=["tinyadmin"])
            wait_until(lambda: service.request("GET", "/", cert=adm)[0] == 200, "the service", timeout=60)
            switches("DISABLE_GATEWAY")
            wait_until(lambda: not reachable(service), "Caddy to stop serving it", timeout=60)
            refused(admin("POST", "access-groups", 403, name="more", rules=[]))
            refused(admin("PUT", "services/Kept", 403, hostname=SERVICE_HOST, upstream="http://echo_service:8000"))
            check(admin("GET", "me")["services"] == [], "not offered")
            check(len(admin("GET", "services")["services"]) == 1, "still listed")
            admin("DELETE", "services/Kept", 204)

        with step("access: switches: a one-time code is always required"):
            switches()
            late = Browser(https)
            late.sign_in(employee(5), "SSO")
            token = late.redeem("POST", "start", blueprint="sso")
            plain = invite("guests", **to_email("plain@e2e.test"))
            guest = Browser(https)
            guest_token = guest.redeem("POST", "init", redeem_code=plain["redeem_code"])
            switches("REQUIRE_CODE")
            check(admin("GET", "me")["code_required"] is True, "shown in the panel")
            # tokens and invitations from before
            refused(issue(late, token, "sw5", "/", "email:sw5@e2e.test", 403), "STEPS_MISSING")
            refused(issue(guest, guest_token, "plain", "/", "email:plain@e2e.test", 403), "CODE_REQUIRED")
            refused(Browser(https).redeem("POST", "init", 403, redeem_code=plain["redeem_code"]), "CODE_REQUIRED")
            for sign_in in ({}, {"sign_in": {"provider": "Hub", "username": "x"}}):
                check("one-time code" in json.dumps(invite("guests", expect=403, **to_email("no@e2e.test"), **sign_in)), "no address")
            # the provider vouches for the address, and it still takes a code
            for user, provider, name, subject in ((employee(6), "SSO", "sw6", "/"), (gh_user(27, "sw27", "staff"), "Hub", "sw27", "/CN=sw27")):
                browser = Browser(https)
                offer = next(o for o in browser.sign_in(user, provider)["offers"])
                check([s["type"] for s in offer["steps"]] == ["EMAIL"], f"{offer}")
                refused(browser.redeem("POST", "start", 403, blueprint=offer["blueprint"]), "STEPS_MISSING")
                browser.confirm(offer["steps"][0], f"{name}@e2e.test")
                browser.collect(workdir, name, subject, f"email:{name}@e2e.test", blueprint=offer["blueprint"])
            # also if the address isn't in the certificate; an account without one gets nothing
            admin("POST", "blueprints", 201, name="usernames", **blueprint, self_service={
                "provider": "SSO", "common_name": "{username}", "subject_alt_names": ["dns:{username}.e2e.test"], "conditions": []})
            offers = {o["blueprint"]: o for o in Browser(https).sign_in(employee(7), "SSO")["offers"]}
            check([s["type"] for s in offers["usernames"]["steps"]] == ["EMAIL"], f"{offers}")
            check(offers["usernames"]["subject_alt_names"] == ["dns:sw7.e2e.test"], f"{offers}")
            # a username with a dot could be the name of any host, unless a domain follows
            dotted = {**employee(9), "claims": {"preferred_username": "intranet.corp"}}
            for template, names in (("dns:{username}", []), ("dns:{username}.test", []), ("dns:{id}.{username}", []),
                                    ("dns:{username}.users.e2e.test", ["dns:intranet.corp.users.e2e.test"])):
                admin("PUT", "blueprints/usernames", **blueprint, self_service={
                    "provider": "SSO", "common_name": "{username}", "subject_alt_names": [template], "conditions": []})
                offer = next(o for o in Browser(https).sign_in(dotted, "SSO")["offers"] if o["blueprint"] == "usernames")
                check((offer["subject_alt_names"], bool(offer["problem"])) == (names, not names), f"{template}: {offer}")
            admin("PUT", "blueprints/usernames", **blueprint, self_service={
                "provider": "SSO", "common_name": "{username}", "subject_alt_names": ["dns:{username}.e2e.test"], "conditions": []})
            browser = Browser(https)
            offers = browser.sign_in({"sub": "sw-8", "claims": {"preferred_username": "sw8"}, "userinfo": {}}, "SSO")["offers"]
            check([(o["blueprint"], bool(o["problem"]), o["steps"]) for o in offers] == [("usernames", True, [])], f"{offers}")
            refused(browser.redeem("POST", "start", 403, blueprint="usernames"), "CODE_REQUIRED")
            inv = invite("guests", **to_email("coded@e2e.test"), verify_phone="+48 700 100 200")
            browser = Browser(https)
            init = browser.redeem("POST", "init", redeem_code=inv["redeem_code"])
            check(init["token"] is None, "the code of the invitation isn't enough")
            browser.confirm(init["steps"][0], "+48700100200")
            browser.collect(workdir, "coded", "/", "email:coded@e2e.test")
            link = ("exec", "-T", "webapp", "python", "-m", "app.cli", "admin-link", "second")
            out = dc(*link, check_rc=False)
            check(out.returncode == 1 and "--email" in out.stderr, out.stdout + out.stderr)
            out = dc(*link, "--email", "second@e2e.test", check_rc=False)
            check(out.returncode == 0 and "Enter the code" in out.stdout, out.stdout + out.stderr)

        with step("access: switches: a value that isn't clear stops the start"):
            out = dc("run", "--rm", "--no-deps", "-e", "TINYPKI_ENABLE_OIDC=maybe", "webapp", "python", "-c", "import app.config",
                     check_rc=False)
            check(out.returncode != 0 and "TINYPKI_ENABLE_OIDC" in out.stderr, out.stdout + out.stderr)
            switches()

        with step("access: doctor, and the database's schema"):
            out = dc("exec", "-T", "webapp", "python", "-m", "app.cli", "doctor", "--deep", check_rc=False)
            check(out.returncode == 0 and "operator" in out.stdout and "accepts the connection" in out.stdout,
                  out.stdout + out.stderr)
            # the migrations create what the models describe
            out = dc("exec", "-T", "webapp", "alembic", "check", check_rc=False)
            check(out.returncode == 0, out.stdout + out.stderr)
    except Exception:
        if not args.keep:
            log(run(["docker", "logs", MOCK], check_rc=False).stderr[-2000:])
            for name in ("gateway", "caddy-portal", "caddy-http", "dmz"):
                log(dc.logs(name)[-1500:])
            log(dc.logs("webapp")[-5000:])
        raise
    finally:
        if not args.keep:
            run(["docker", "rm", "-f", MOCK, ACME_CLIENT, ECHO], check_rc=False)
            dc("--profile", "tools", "down", "-v", check_rc=False)


def test_wildcard(args, workdir: str) -> None:
    os.chmod(workdir, 0o755)
    override = os.path.join(workdir, "wildcard.override.yml")
    credentials = os.path.join(workdir, "dns.env")
    open(credentials, "w").write("HTTPREQ_ENDPOINT=http://dns-mock:8000\nHTTPREQ_USERNAME=dns\nHTTPREQ_PASSWORD=e2e-dns-secret\n")
    os.chmod(credentials, 0o600)
    open(override, "w").write(f"""
services:
  dns-mock:
    image: ghcr.io/tinypki/tinypki:${{TINYPKI_VERSION:-4}}
    command: ["python3", "/mock_dns.py"]
    volumes: ["{os.path.join(ROOT, 'tests', 'e2e', 'mock_dns.py')}:/mock_dns.py:ro"]
  ca:
    dns: ["${{MOCK_DNS:-127.0.0.1}}"]
  wildcard:
    dns: ["${{MOCK_DNS:-127.0.0.1}}"]
    networks: [wildcard, default]
    environment:
      LEGO_CA_CERTIFICATES: /ca/root.pem
      LEGO_DNS_PROPAGATION_WAIT: 1s
    volumes: ["portal-files:/ca:ro"]
""")
    env = {"TINYPKI_HOSTNAME": WILDCARD_HOST, "TINYPKI_PORTAL_PORT": str(WILDCARD_HTTPS_PORT), "STEPCA_PORT": "19002",
           "TINYPKI_HTTP_PORT": str(WILDCARD_HTTP_PORT), "TINYPKI_ADMIN_PORT": str(WILDCARD_ADMIN_PORT),
           "TINYPKI_SERVICES_PORT": str(WILDCARD_SERVICES_PORT), "TINYPKI_PORTAL_HSTS": "true", "COMPOSE_PROFILES": "dns-01",
           "TINYPKI_PUBLIC_ACME": "https://ca:9000/acme/public/directory", "TINYPKI_PUBLIC_ACME_CHALLENGE": "dns-01",
           "TINYPKI_WILDCARD_DOMAIN": WILDCARD_DOMAIN, "TINYPKI_DNS_PROVIDER": "httpreq",
           "TINYPKI_DNS_CREDENTIALS_FILE": credentials}
    dc = Compose(WILDCARD_PROJECT, ["compose.yml"] + (["compose.build.yml"] if args.build else []) + [override], env)
    https = TinyPKI(f"https://{WILDCARD_HOST}:{WILDCARD_HTTPS_PORT}", f"https://{ADMIN_HOST}:{WILDCARD_ADMIN_PORT}")

    def names_and_key(port: int, host: str) -> tuple[str, str]:
        pem = server_cert(port, host)
        return (openssl("x509", "-noout", "-ext", "subjectAltName", input=pem).split("\n")[1].strip(),
                openssl("x509", "-noout", "-pubkey", input=pem))

    try:
        with step("wildcard: the portal's certificate with dns-01"):
            dc("up", "-d", *(["--build"] if args.build else []), "dns-mock", timeout=1800)
            address = run(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                           dc("ps", "-q", "dns-mock").stdout.strip()]).stdout.strip()
            env["MOCK_DNS"] = address
            dc("up", "-d", *(["--build"] if args.build else []), "--wait", "caddy-admin", timeout=1800)
            dc("exec", "-T", "ca", "step", "ca", "provisioner", "add", "public", "--type", "ACME", "--admin-subject", "step",
               "--admin-provisioner", "admin", "--admin-password-file", "/run/secrets/ca/password",
               "--ca-url", "https://localhost:9000", "--root", "/home/step/certs/root_ca.crt")
            dc("up", "-d", timeout=300)
            root = os.path.join(workdir, "wildcard-root.pem")
            open(root, "w").write(dc("exec", "-T", "ca", "cat", "/home/step/certs/root_ca.crt").stdout)
            https.cafile = root
            https.wait_ready("TinyPKI")
            names, portal_key = names_and_key(WILDCARD_HTTPS_PORT, WILDCARD_HOST)
            check(names == f"DNS:*.{WILDCARD_DOMAIN}", f"the portal's certificate: {names}")
            adm = redeem_client_side(https, workdir, invitation_code(dc.logs("bootstrap")), "wildcard-adm", "/CN=tinyadmin",
                                     "DNS:tinyadmin")

        with step("wildcard: services"):
            def publish(name: str, hostname: str, expect: int = 201) -> dict:
                return https.json("POST", "/api/services", cert=adm, expect=expect, body={
                    "name": name, "hostname": hostname, "upstream": "http://10.255.255.1:1", "collaborators": ["tinyadmin"]})

            service = Http(publish("App", WILDCARD_SERVICE_HOST)["url"], https.cafile)
            check(service.base == f"https://{WILDCARD_SERVICE_HOST}:{WILDCARD_SERVICES_PORT}", service.base)
            wait_until(lambda: service.request("GET", "/", cert=adm)[0] == 502, "Caddy (nothing answers behind it)", timeout=60)
            # only the portal's switch is on here
            for site, expected in ((Http(https.base, https.cafile), "max-age=31536000"), (https.panel, None), (service, None)):
                headers = site.request("GET", "/", cert=adm)[2]
                check(headers.get("Strict-Transport-Security") == expected, f"HSTS of {site.base}: {headers}")
            names, key = names_and_key(WILDCARD_SERVICES_PORT, WILDCARD_SERVICE_HOST)
            check(names == f"DNS:*.{WILDCARD_DOMAIN}" and key != portal_key, f"the service's certificate, with a key of its own: {names}")
            # what the certificate isn't for
            for hostname in (WILDCARD_DOMAIN, f"a.b.{WILDCARD_DOMAIN}", "app.other.test", f"x{WILDCARD_DOMAIN}", WILDCARD_HOST):
                publish("Other", hostname, 422)
            # nobody learns which services there are: not without a certificate, not from what was issued
            check(no_answer(service) and no_answer(service, hostname=f"no-such.{WILDCARD_DOMAIN}"), "without a certificate")
            issued = https.json("GET", f"/api/x509/certs?search={WILDCARD_SERVICE_HOST}", cert=adm)["result"]["count"]
            check(issued == 0, f"certificates with the service's name: {issued}")
            check_gateway(dc)
            check(redirected(Http(f"http://{WILDCARD_HOST}:{WILDCARD_HTTP_PORT}", None), "/.well-known/acme-challenge/x",
                             WILDCARD_SERVICES_PORT, WILDCARD_HOST), "plain HTTP")

        with step("wildcard: who can read the DNS provider's credentials and the keys"):
            for name in ("caddy-portal", "gateway", "caddy-http", "webapp", "dmz"):
                inspected = run(["docker", "inspect", dc("ps", "-q", name).stdout.strip()]).stdout
                check("dns.env" not in inspected and "e2e-dns-secret" not in inspected, f"{name} has the credentials")
                check(f"{WILDCARD_PROJECT}_wildcard:" not in inspected and (f"{WILDCARD_PROJECT}_wildcard-" in inspected)
                      == (name in ("caddy-portal", "gateway")), f"{name} has the wrong keys")

        with step("wildcard: a renewed certificate is picked up"):
            sites = ((WILDCARD_HTTPS_PORT, WILDCARD_HOST), (WILDCARD_SERVICES_PORT, WILDCARD_SERVICE_HOST))
            old = [server_serial(*site) for site in sites]
            dc("exec", "-T", "wildcard", "sh", "-c", "rm -r /data/*/certificates")
            dc("restart", "-t", "5", "wildcard")
            for site, serial in zip(sites, old):
                wait_until(lambda: server_serial(*site) != serial, f"the new certificate at {site}", timeout=90)
    except Exception:
        if not args.keep:
            for name in ("wildcard", "gateway", "caddy-portal", "ca", "webapp"):
                log(f"--- log of {name}\n" + dc.logs(name)[-2000:])
        raise
    finally:
        if not args.keep:
            dc("--profile", "tools", "--profile", "dns-01", "down", "-v", "--remove-orphans", check_rc=False)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-build", dest="build", action="store_false", help="Use existing images")
    parser.add_argument("--keep", action="store_true", help="Keep the containers on failure")
    parser.add_argument("--only", choices=["bundle", "attach", "access", "wildcard"], help="Run one scenario")
    args = parser.parse_args()

    for tool in ("docker", "openssl"):
        if not shutil.which(tool):
            log(f"{tool} is required")
            return 2

    workdir = tempfile.mkdtemp(prefix="tinypki-e2e-")
    failed = False

    try:
        if args.only in (None, "bundle"):
            test_bundle(args, workdir)
        if args.only in (None, "attach"):
            # the bundle run builds the images; attach reuses them
            args.build = args.build and args.only == "attach"
            test_attach(args, workdir)
        if args.only in (None, "access"):
            args.build = args.build and args.only == "access"
            test_access(args, workdir)
        if args.only in (None, "wildcard"):
            args.build = args.build and args.only == "wildcard"
            test_wildcard(args, workdir)
    except Exception:  # noqa
        failed = True
        traceback.print_exc()
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    log("FAILED" if failed else "All end-to-end tests passed.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
