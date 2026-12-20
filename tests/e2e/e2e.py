#!/usr/bin/env python3
"""
End-to-end test of the TinyPKI bundle and attach mode, against real containers.

    python3 tests/e2e/e2e.py                 # build the images from this repository
    python3 tests/e2e/e2e.py --no-build      # use the images that exist already (TINYPKI_VERSION, default: latest)
    python3 tests/e2e/e2e.py --keep          # leave the containers running on failure, for debugging

Needs Docker with Compose (volume subpath support) and the `openssl` command. Uses its own compose projects,
ports and networks, and removes everything it created when it's done.

Bundle: fresh install with automatic bootstrap; first administrator onboarded through the printed invitation;
sign-in through Caddy with and without a certificate; regular user denied; immediate revocation of an administrator certificate; CRL over plain HTTP verified with openssl; reserved names refused;
doctor; backup, `down -v`, restore, and the same administrator certificate working again.

Attach: an "existing" Step CA with PostgreSQL in its own network, database grants from docs/attach.md, TinyPKI
started with compose.attach.yml, existing certificates indexed, bootstrap, sign-in through Caddy, doctor --deep.
"""
import argparse
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.error
import urllib.request
from contextlib import contextmanager

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

HOST = "tinypki.home"
HTTPS_PORT = 19443
HTTP_PORT = 19080
STEPCA_PORT = 19000

BUNDLE_PROJECT = "tinypki-e2e"
ATTACH_PROJECT = "tinypki-e2e-attach"
ATTACH_HOST = "pki.e2e.test"
ATTACH_HTTPS_PORT = 19445
ATTACH_HTTP_PORT = 19082
ATTACH_NETWORK = "tinypki-e2e-ext"
EXT_DB = "tinypki-e2e-ext-db"
EXT_CA = "tinypki-e2e-ext-ca"

# resolve the test hostnames to localhost without touching /etc/hosts
_getaddrinfo = socket.getaddrinfo
socket.getaddrinfo = lambda host, *a, **k: _getaddrinfo("127.0.0.1" if host in (HOST, ATTACH_HOST) else host, *a, **k)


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

    def request(self, method: str, path: str, *, cert: tuple[str, str] | None = None, body: dict | None = None):
        if self.base.startswith("https"):
            ctx = ssl.create_default_context(cafile=self.cafile) if self.cafile else ssl._create_unverified_context()
            if cert:
                ctx.load_cert_chain(*cert)
        else:
            ctx = None

        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"} if data else {})
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx),
                                             _NoRedirect()) if ctx else urllib.request.build_opener(_NoRedirect())
        try:
            with opener.open(req, timeout=30) as res:
                return res.status, res.read(), dict(res.headers)
        except urllib.error.HTTPError as e:
            return e.code, e.read(), dict(e.headers)

    def json(self, method: str, path: str, *, expect: int = 200, **kw):
        status, content, _ = self.request(method, path, **kw)
        check(status == expect, f"{method} {path}: expected HTTP {expect}, got {status}: {content[:300]!r}")
        return json.loads(content) if content else None


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def openssl(*args: str, input: str | None = None) -> str:
    return run(["openssl", *args], input=input).stdout


def new_csr(workdir: str, name: str, subject: str, san: str) -> tuple[str, str]:
    key = os.path.join(workdir, f"{name}.key")
    csr = os.path.join(workdir, f"{name}.csr")
    openssl("ecparam", "-genkey", "-name", "prime256v1", "-noout", "-out", key)
    openssl("req", "-new", "-key", key, "-subj", subject, "-addext", f"subjectAltName={san}", "-out", csr)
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


# --- bundle ---

def test_bundle(args, workdir: str) -> None:
    backups = os.path.join(workdir, "backups")
    os.makedirs(backups)
    env = {"TINYPKI_HOSTNAME": HOST, "TINYPKI_HTTPS_PORT": str(HTTPS_PORT), "TINYPKI_HTTP_PORT": str(HTTP_PORT),
           "STEPCA_PORT": str(STEPCA_PORT), "TINYPKI_BACKUP_DIR": backups}
    files = ["compose.yml"] + (["compose.build.yml"] if args.build else [])
    dc = Compose(BUNDLE_PROJECT, files, env)
    https = Http(f"https://{HOST}:{HTTPS_PORT}", None)
    http = Http(f"http://{HOST}:{HTTP_PORT}", None)

    try:
        with step("bundle: start from scratch"):
            dc("up", "-d", *(["--build"] if args.build else []), "--wait", timeout=1800)
            ps = dc("ps", "-a", "--format", "json").stdout
            states = {json.loads(line)["Service"]: json.loads(line)["State"] for line in ps.splitlines() if line}
            check(states.get("bootstrap") == "exited" and states.get("caddy") == "running", f"services: {states}")

        with step("bundle: bootstrap output, Caddy certificate"):
            boot = dc.logs("bootstrap")
            check("Created provisioner 'tinypki'" in boot and "WARNING" not in boot, boot[-2000:])
            code = invitation_code(boot)
            fingerprint = re.search(r"root fingerprint \(SHA-256\): ([0-9a-f]{64})", boot).group(1)
            wait_until(lambda: https.request("GET", "/public/healthz")[0] == 200, "Caddy to serve TinyPKI")

            status, roots, _ = https.request("GET", "/public/api/roots.pem")
            root = os.path.join(workdir, "root.pem")
            open(root, "wb").write(roots)
            got = openssl("x509", "-in", root, "-noout", "-fingerprint", "-sha256").split("=")[1].strip()
            check(got.replace(":", "").lower() == fingerprint, "served root doesn't match the bootstrap fingerprint")
            https.cafile = root
            https.request("GET", "/public/healthz")  # Caddy's certificate now verified against the root

        with step("bundle: first administrator signs in"):
            adm = redeem_client_side(https, workdir, code, "adm", "/CN=tinyadmin", "DNS:tinyadmin")
            crl_dp = openssl("x509", "-in", adm[0], "-noout", "-ext", "crlDistributionPoints")
            check(f"http://{HOST}:{HTTP_PORT}/public/api/crl" in crl_dp, f"unexpected CRL DP: {crl_dp}")
            admins = https.json("GET", "/api/admins", cert=adm)["admins"]
            check([a["identity"] for a in admins] == ["tinyadmin"], f"admins: {admins}")
            check(https.request("GET", "/api/admins")[0] == 401, "no certificate must be rejected")
            status, _, _ = https.request("POST", "/public/api/redeem/init", body={"redeem_code": code})
            check(status == 403, f"reused invitation code must be rejected, got {status}")

        with step("bundle: a regular user is not an administrator"):
            inv = https.json("POST", "/api/invitations/default", cert=adm, body={
                "subject_mode": "DEFAULT", "req_default": {"subject_common_name": "alice",
                                                          "subject_alt_names": ["email:alice@example.com"]}})
            alice = redeem_client_side(https, workdir, inv["redeem_code"], "alice", "/CN=alice",
                                       "email:alice@example.com")
            status, content, _ = https.request("GET", "/api/admins", cert=alice)
            check(status == 403 and b"AUTH_NOT_ADMIN" in content, f"alice: {status} {content[:200]!r}")

        with step("bundle: reserved and administrator names are refused"):
            for name in ("step", "tinypki-admin", "tinyadmin"):
                status, content, _ = https.request("POST", "/api/invitations/default", cert=adm, body={
                    "subject_mode": "DEFAULT",
                    "req_default": {"subject_common_name": name, "subject_alt_names": [f"dns:{name}"]}})
                check(status == 400, f"invitation for {name}: expected 400, got {status} {content[:200]!r}")

        with step("bundle: revoking an administrator certificate takes effect immediately"):
            inv = https.json("POST", "/api/invitations/default", cert=adm, body={
                "subject_mode": "DEFAULT", "grants_admin": True,
                "req_default": {"subject_common_name": "tinyadmin", "subject_alt_names": ["dns:tinyadmin"]}})
            adm2 = redeem_client_side(https, workdir, inv["redeem_code"], "adm2", "/CN=tinyadmin", "DNS:tinyadmin")
            check(https.request("GET", "/api/admins", cert=adm2)[0] == 200, "second admin certificate must work")
            https.json("POST", "/api/x509/revoke", cert=adm,
                       body={"serial_no": serial_of(adm2[0]), "reason": "keyCompromise"})
            status, content, _ = https.request("GET", "/api/admins", cert=adm2)
            check(status == 401 and b"CLIENT_CERT_REVOKED" in content, f"revoked: {status} {content[:200]!r}")
            check(https.request("GET", "/api/admins", cert=adm)[0] == 200, "first admin must still work")

        with step("bundle: CRL over plain HTTP, verified with openssl"):
            status, crl_der, headers = http.request("GET", "/public/api/crl")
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
            revoked = verify(adm2[0])
            check(revoked.returncode != 0 and "revoked" in (revoked.stdout + revoked.stderr), revoked.stdout)
            status, _, headers = http.request("GET", "/ui/admins")
            check(status in (301, 302, 308) and headers.get("Location", "").startswith(f"https://{HOST}"),
                  f"HTTP must redirect to HTTPS, got {status} {headers.get('Location')}")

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
            wait_until(lambda: https.request("GET", "/public/healthz")[0] == 200, "TinyPKI after restore")
            check(https.request("GET", "/api/admins", cert=adm)[0] == 200, "administrator certificate after restore")
            status, content, _ = https.request("GET", "/api/admins", cert=adm2)
            check(status == 401, f"revoked certificate after restore: {status}")
            invitations = https.json("GET", "/api/invitations", cert=adm)["invitations"]
            check(any(i["subject_common_name"] == "alice" for i in invitations), "invitations after restore")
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

    tag = os.environ.get("TINYPKI_VERSION", "latest")
    override = os.path.join(workdir, "attach.override.yml")
    open(override, "w").write(f"""
services:
  bootstrap:
    networks: [default, ext]
  webapp:
    networks: [default, ext]
  caddy:
    networks:
      default: {{}}
      ext:
        aliases: [{ATTACH_HOST}]
networks:
  ext:
    name: {ATTACH_NETWORK}
    external: true
""")
    env = {
        "TINYPKI_HOSTNAME": ATTACH_HOST, "TINYPKI_HTTPS_PORT": str(ATTACH_HTTPS_PORT),
        "TINYPKI_HTTP_PORT": str(ATTACH_HTTP_PORT), "TINYPKI_WEBAPP_PORT": "19081",
        "STEPCA_URL": "https://ca.ext:9000",
        "STEPCA_DATABASE_URL": f"postgresql://tinypki:tinypki-db-e2e@{EXT_DB}:5432/stepca",
        "TINYPKI_DATABASE_URL": f"postgresql://tinypki:tinypki-db-e2e@{EXT_DB}:5432/tinypki",
        "TINYPKI_BOOTSTRAP_PASSWORD_PATH": ca_pw,
    }
    files = ["compose.attach.yml"] + (["compose.attach.build.yml"] if args.build else []) + [override]
    dc = Compose(ATTACH_PROJECT, files, env)
    https = Http(f"https://{ATTACH_HOST}:{ATTACH_HTTPS_PORT}", None)

    try:
        with step("attach: an existing Step CA with PostgreSQL"):
            run(["docker", "network", "create", ATTACH_NETWORK])
            run(["docker", "run", "-d", "--name", EXT_DB, "--network", ATTACH_NETWORK, "-e", "POSTGRES_PASSWORD=pg",
                 "--tmpfs", "/var/lib/postgresql", "postgres:18.1-alpine"])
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
                 "-e", f"STEPCA_CRL_IDP_URL=http://{ATTACH_HOST}:{ATTACH_HTTP_PORT}/public/api/crl",
                 f"ghcr.io/icedevml/tinypki-ca:{tag}"])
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
            code = invitation_code(boot)
            dc("up", "-d", "--wait", timeout=600)
            wait_until(lambda: https.request("GET", "/public/healthz")[0] == 200, "Caddy (certificate via ACME)")
            adm = redeem_client_side(https, workdir, code, "attach-adm", "/CN=tinyadmin", "DNS:tinyadmin")
            check(https.request("GET", "/api/admins", cert=adm)[0] == 200, "attach: admin sign-in")
            check(https.request("GET", "/api/admins")[0] == 401, "attach: no certificate")
            certs = https.json("GET", "/api/x509/certs?search=existing", cert=adm)["result"]["data"]
            check([c["subject_name"] for c in certs] == ["CN=existing.example"], f"existing certs: {certs}")

        with step("attach: doctor --deep"):
            out = dc("exec", "-T", "webapp", "python", "-m", "app.cli", "doctor", "--deep", check_rc=False)
            check(out.returncode == 0, out.stdout + out.stderr)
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


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-build", dest="build", action="store_false", help="Use existing images")
    parser.add_argument("--keep", action="store_true", help="Keep the containers on failure")
    parser.add_argument("--only", choices=["bundle", "attach"], help="Run one scenario")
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
    except Exception:  # noqa
        failed = True
        traceback.print_exc()
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    log("FAILED" if failed else "All end-to-end tests passed.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
