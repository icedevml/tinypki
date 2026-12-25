"""
Authentication of panel users by their client certificate.

The reverse proxy terminates TLS and verifies the certificate chain. TinyPKI then accepts the certificate only if:
  - it is in the index of Step CA's database (same serial number and SHA-256 fingerprint),
  - it isn't revoked or expired,
  - it was issued by a provisioner that is allowed for signing in, by default only TinyPKI's own (a certificate with
    the same name from any other provisioner of the same CA isn't enough, also if it's registered in TinyPKI),
  - it allows client authentication,
  - its CN, a DNS SAN or an e-mail SAN is a registered panel user (an administrator or an operator).

The last condition and the one about provisioners only decide about the access to the panel. A certificate that fails just
these is still valid, for other services, and its owner is told so instead of getting an error (GET /api/me).

Revocation takes effect as soon as it is indexed (immediately when revoked through TinyPKI); no CRL is involved.
While the index isn't up to date, revocations may be missing from it, so nobody can sign in.
"""
import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID
from sqlmodel import Session

from .admins import allows_client_auth, cert_identities, find_admin, sign_in_provisioners
from .exc import TinyPKIError, TinyPKIErrorReason
from ..dbmodels.index import Certificate, Revocation
from ..dbmodels.tinypki import AdminRole
from ..dependencies import auth_engine, auth_threads
from ..indexer import indexer


@dataclass
class ClientIdentity:
    identity: str
    common_name: Optional[str]
    serial_no: str
    # None: no access to the panel, because of `refusal`
    role: Optional[AdminRole] = None
    refusal: Optional[TinyPKIError] = None

    def as_state(self) -> dict:
        return {"identity": self.identity, "Common Name": self.common_name, "serial_no": self.serial_no,
                "role": self.role}


def valid_certificate(session: Session, cert: x509.Certificate) -> Certificate:
    """The certificate's entry in the index; an error unless it's valid, whatever it gives access to."""
    serial = str(cert.serial_number)
    indexed = session.get(Certificate, serial)

    if not indexed or indexed.fingerprint_sha256 != cert.fingerprint(hashes.SHA256()).hex():
        raise TinyPKIError(401, TinyPKIErrorReason.CLIENT_CERT_UNKNOWN)

    if session.get(Revocation, serial):
        raise TinyPKIError(401, TinyPKIErrorReason.CLIENT_CERT_REVOKED)

    now = datetime.now(timezone.utc).replace(tzinfo=None)

    if not (indexed.time_not_before <= now <= indexed.time_not_after):
        raise TinyPKIError(401, TinyPKIErrorReason.CLIENT_CERT_EXPIRED)

    if not allows_client_auth(cert):
        raise TinyPKIError(401, TinyPKIErrorReason.CLIENT_CERT_INVALID)

    return indexed


def _check(cert: x509.Certificate) -> ClientIdentity:
    with Session(auth_engine) as session:
        indexed = valid_certificate(session, cert)
        serial = indexed.serial_no
        cn = next((a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)), None)
        admin = refusal = None

        if indexed.provisioner_name not in sign_in_provisioners(session):
            refusal = TinyPKIError(401, TinyPKIErrorReason.CLIENT_CERT_FOREIGN_PROVISIONER)
        elif not (admin := find_admin(session, cert_identities(cert))):
            refusal = TinyPKIError(403, TinyPKIErrorReason.AUTH_NOT_ADMIN)

        if admin:
            return ClientIdentity(identity=admin.identity, common_name=cn, serial_no=serial, role=admin.role)

        name = cn or next((san.partition(":")[2] for san in indexed.subject_alt_names or []), None) or serial
        return ClientIdentity(identity=name, common_name=cn, serial_no=serial, refusal=refusal)


async def with_current_index[T](cert_der: bytes, check: Callable[[x509.Certificate], T]) -> T:
    """
    check() in one of the threads that only do this, once more if the certificate is so new that it has to be indexed first.
    """
    loop = asyncio.get_running_loop()

    if indexer.is_stale():
        raise TinyPKIError(503, TinyPKIErrorReason.INDEX_STALE, headers={"Retry-After": "5"})

    try:
        cert = x509.load_der_x509_certificate(cert_der)
    except ValueError:
        raise TinyPKIError(401, TinyPKIErrorReason.CLIENT_CERT_INVALID)

    try:
        return await loop.run_in_executor(auth_threads, check, cert)
    except TinyPKIError as e:
        if e.reason != TinyPKIErrorReason.CLIENT_CERT_UNKNOWN:
            raise

    # may have been issued a moment ago and not indexed yet
    await indexer.index_serials_async([str(cert.serial_number)])
    return await loop.run_in_executor(auth_threads, check, cert)


async def authenticate_client_cert(cert_der: bytes) -> ClientIdentity:
    return await with_current_index(cert_der, _check)
