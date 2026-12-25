"""
Certificates of the reverse proxies.

TinyPKI issues them through its own provisioner and writes them next to Step CA's certificates, where Caddy picks them up.
Nothing has to be reachable by Step CA for that, names ending with `.localhost` work, and the reverse proxies that face the
Internet need no connection to Step CA. Certificates of published services are issued in the same way (gateway_config.py).
Only the extranet can have certificates from a public CA instead (TINYPKI_PUBLIC_ACME). Caddy obtains those with http-01, and
the bundle's `wildcard` service with dns-01.
"""
import asyncio
import os
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

import structlog
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, load_pem_private_key
from sqlmodel import Session

from .default_jwk import get_default_jwk_provisioner
from .exc import NoDefaultProvisioner
from .key_spec import KeySpec
from .provisioner_store import load_provisioner
from .san_utils import unmap_sans
from ..config import (LOG_NAME, PUBLIC_ACME, TINYPKI_ADMIN_DIR, TINYPKI_ADMIN_URL, TINYPKI_MANAGED_PROVISIONER, TINYPKI_PORTAL_DIR,
                      TINYPKI_PUBLIC_URL)
from ..dependencies import engine
from ..stepapi.provisioner import get_provisioner_max_days
from ..stepapi.sign import CSR, sign_csr

logger = structlog.stdlib.get_logger(LOG_NAME)

# certificate chain and private key in one file, so that they are always replaced together
FILE_NAME = "server.pem"
KEY_ALGORITHM = "ECDSA/P-384/SHA-384"
VALIDITY = timedelta(days=90)
CHECK_SECONDS = 3600
RETRY_SECONDS = 5


def _hostname(url: str | None) -> str | None:
    return (urlsplit(url or "").hostname or "").lower() or None


def is_issued_here(hostname: str) -> bool:
    """Whether TinyPKI issues the certificate for a hostname of the extranet, and not the public CA."""
    return not PUBLIC_ACME or hostname == "localhost" or hostname.endswith(".localhost")


def own_certificates() -> list[tuple[str, str]]:
    """Directories and hostnames of the certificates TinyPKI issues for the reverse proxies themselves."""
    panel, portal = _hostname(TINYPKI_ADMIN_URL), _hostname(TINYPKI_PUBLIC_URL)
    return ([(TINYPKI_ADMIN_DIR, panel)] if TINYPKI_ADMIN_DIR and panel else []) \
        + ([(TINYPKI_PORTAL_DIR, portal)] if TINYPKI_PORTAL_DIR and portal and is_issued_here(portal) else [])


def _is_current(directory: str, hostname: str, file_name: str) -> bool:
    """Whether the stored certificate is for this hostname and CA, matches its key and isn't due for renewal."""
    try:
        with open(os.path.join(directory, file_name), "rb") as f:
            pem = f.read()
        with open(os.path.join(directory, "intermediates.pem"), "rb") as f:
            intermediates = x509.load_pem_x509_certificates(f.read())

        cert = x509.load_pem_x509_certificates(pem)[0]

        if load_pem_private_key(pem, None).public_key() != cert.public_key():
            return False

        issuer = next(ca for ca in intermediates if ca.subject == cert.issuer)
        cert.verify_directly_issued_by(issuer)
    except (OSError, ValueError, TypeError, InvalidSignature, StopIteration):
        return False

    # renewed when a third of its validity is left
    return (unmap_sans(cert) == [f"dns:{hostname}"]
            and cert.not_valid_after_utc - datetime.now(timezone.utc)
            > (cert.not_valid_after_utc - cert.not_valid_before_utc) / 3)


def _provisioner() -> dict:
    with Session(engine) as session:
        return load_provisioner(session, TINYPKI_MANAGED_PROVISIONER) or get_default_jwk_provisioner(session)


def _write(directory: str, content: bytes, file_name: str) -> None:
    tmp = os.path.join(directory, f".{file_name}.tmp")

    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
        f.write(content)

    os.replace(tmp, os.path.join(directory, file_name))


async def ensure_server_cert(directory: str, hostname: str, file_name: str = FILE_NAME) -> None:
    """Issue the certificate, unless the stored one is still good."""
    if _is_current(directory, hostname, file_name):
        return

    csr = CSR(cn=hostname, sans=[f"dns:{hostname}"])
    csr.generate(KeySpec.from_string(KEY_ALGORITHM))

    provisioner = await asyncio.to_thread(_provisioner)
    max_days = max(1, await get_provisioner_max_days(provisioner["name"]))

    res = await sign_csr(
        provisioner=provisioner,
        csr_pem=csr.csr_pem_bytes.decode("ascii"),
        subject=hostname,
        sans=[hostname],
        not_before="-1m",
        not_after=f"{min(VALIDITY.days, max_days) * 24}h",
        template_data={},
    )

    chain = [res["cert"]] + [c for c in res["chain"] if c != res["cert"]]
    _write(directory, b"".join(c.public_bytes(Encoding.PEM) for c in chain)
           + csr.private_key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()), file_name)
    logger.info("Issued the reverse proxy's certificate", hostname=hostname,
                not_after=res["cert"].not_valid_after_utc.isoformat())


async def try_ensure_server_cert(directory: str, hostname: str) -> bool:
    try:
        await ensure_server_cert(directory, hostname)
        return True
    except NoDefaultProvisioner:
        logger.info("The reverse proxy's certificate will be issued after bootstrap", hostname=hostname)
    except Exception as e:  # noqa
        logger.warning("Unable to issue the reverse proxy's certificate, retrying", hostname=hostname,
                       error=f"{e.__class__.__name__}: {e}")

    return False


async def keep_server_certs() -> None:
    """Retry until the certificates are issued (bootstrap may not have run yet), then renew them before they expire."""
    while True:
        ok = [await try_ensure_server_cert(directory, hostname) for directory, hostname in own_certificates()]
        await asyncio.sleep(CHECK_SECONDS if all(ok) else RETRY_SECONDS)
