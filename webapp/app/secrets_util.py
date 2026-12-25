"""
Secret derivation and generation shared by the app configuration and `app.cli gen-secrets`.
Deliberately free of imports from app.config, so that gen-secrets works before any configuration exists.
"""
import base64
import os
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def derive_key(master_secret: str, purpose: str, length: int = 32) -> bytes:
    """HKDF-SHA256 (RFC 5869) of the master secret, one key per purpose."""
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=b"tinypki", info=purpose.encode("utf-8")) \
        .derive(master_secret.encode("utf-8"))


def derive_token(master_secret: str, purpose: str) -> str:
    return base64.urlsafe_b64encode(derive_key(master_secret, purpose)).decode("ascii").rstrip("=")


# for the webapp: the panel's reverse proxy and the DMZ, which may do different things (internal/proxy.py)
PROXY_AUTH_PURPOSE = "proxy-auth/v1"
DMZ_AUTH_PURPOSE = "dmz-auth/v1"
# for the DMZ (dmz/): the two reverse proxies that face the Internet, which can't connect to the webapp
PORTAL_AUTH_PURPOSE = "portal-auth/v1"
GATEWAY_AUTH_PURPOSE = "gateway-auth/v1"

# uid/gid of the users the official images run as
UID_ROOT = 0
UID_TINYPKI = 10001 # ghcr.io/icedevml/tinypki (webapp/Dockerfile)
UID_DMZ = 10002     # ghcr.io/icedevml/tinypki-dmz (frontend/Dockerfile)
UID_STEP = 1000     # smallstep/step-ca
UID_POSTGRES = 70   # postgres:*-alpine


def _random_secret() -> str:
    return secrets.token_urlsafe(32)


def _write(path: str, value: str, owner: int, *, overwrite: bool) -> bool:
    if os.path.exists(path) and not overwrite:
        return False

    os.makedirs(os.path.dirname(path), mode=0o755, exist_ok=True)
    tmp = path + ".tmp"

    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o400), "w") as f:
        f.write(value)

    if os.geteuid() == 0:
        os.chown(tmp, owner, owner)

    os.replace(tmp, path)
    return True


def _own(path: str, owner: int) -> None:
    """Also for files written by earlier versions, whose services ran as other users."""
    if os.geteuid() == 0 and os.stat(path).st_uid != owner:
        os.chown(path, owner, owner)


def _read(path: str) -> str:
    with open(path, "r") as f:
        return f.read().strip()


def generate_secrets(root: str, *, attach: bool = False) -> list[str]:
    """
    Create the secrets of the bundled docker compose setup under `root`, one directory per service, each
    file readable only by the user that service runs as. Existing values are never replaced; copies shared
    between services are refreshed from their canonical file. Returns the files that were created.

        webapp/tinypki_secret     master secret of TinyPKI
        webapp/db_password        password of the "tinypki" database role (copy)
        bootstrap/stepca_password password of Step CA's first provisioner (copy), used once by bootstrap
        ca/password               Step CA's key and first provisioner password
        ca/db_password            password of the "stepca" database role (copy)
        db/postgres_password      PostgreSQL superuser
        db/stepca_password        password of the "stepca" database role
        db/tinypki_password       password of the "tinypki" database role
        caddy-admin/proxy_auth_token, dmz/webapp_token
                                  the panel's and the DMZ's token of the X-TinyPKI-Proxy header for the webapp
        caddy-portal/proxy_auth_token, gateway/proxy_auth_token
                                  the same for the DMZ, from the portal's reverse proxy and the services'
        dmz/portal_token, dmz/gateway_token
                                  their copies. All these tokens are derived from the master secret

    With attach=True only webapp/tinypki_secret and the tokens are created.
    """
    created = []

    def canonical(rel: str, owner: int) -> str:
        path = os.path.join(root, rel)

        if _write(path, _random_secret(), owner, overwrite=False):
            created.append(rel)

        _own(path, owner)

        return _read(path)

    def copy(rel: str, value: str, owner: int) -> None:
        path = os.path.join(root, rel)
        existed = os.path.exists(path)
        _write(path, value, owner, overwrite=True)

        if not existed:
            created.append(rel)

    master = canonical("webapp/tinypki_secret", UID_TINYPKI)
    copy("caddy-admin/proxy_auth_token", derive_token(master, PROXY_AUTH_PURPOSE), UID_ROOT)
    copy("dmz/webapp_token", derive_token(master, DMZ_AUTH_PURPOSE), UID_DMZ)

    for proxy, name, purpose in (("caddy-portal", "portal", PORTAL_AUTH_PURPOSE), ("gateway", "gateway", GATEWAY_AUTH_PURPOSE)):
        copy(f"{proxy}/proxy_auth_token", derive_token(master, purpose), UID_ROOT)
        copy(f"dmz/{name}_token", derive_token(master, purpose), UID_DMZ)

    tokens = ("caddy-admin", "caddy-portal", "gateway", "dmz")

    if attach:
        # attach mode (compose.attach.yml): Step CA and the databases are managed elsewhere
        for directory in ("webapp", *tokens):
            os.chmod(os.path.join(root, directory), 0o755)

        return created

    ca_password = canonical("ca/password", UID_STEP)
    canonical("db/postgres_password", UID_POSTGRES)
    stepca_db = canonical("db/stepca_password", UID_POSTGRES)
    tinypki_db = canonical("db/tinypki_password", UID_POSTGRES)

    copy("webapp/db_password", tinypki_db, UID_TINYPKI)
    copy("ca/db_password", stepca_db, UID_STEP)
    copy("bootstrap/stepca_password", ca_password, UID_TINYPKI)

    for directory in ("webapp", "bootstrap", "ca", "db", *tokens):
        os.chmod(os.path.join(root, directory), 0o755)

    return created


def give_to_tinypki(directory: str) -> None:
    """Let the webapp, which doesn't run as root, write to a directory (a volume created by an earlier version)."""
    if os.geteuid() == 0:
        os.chown(directory, UID_TINYPKI, UID_TINYPKI)
