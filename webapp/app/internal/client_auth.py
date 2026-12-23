"""
Authentication of panel users by their client certificate.

The reverse proxy terminates TLS and verifies the certificate chain. TinyPKI then accepts the certificate only if:
  - it is in the index of Step CA's database (same serial number and SHA-256 fingerprint),
  - it isn't revoked or expired,
  - it was issued by a provisioner registered in TinyPKI (a certificate with the same name from any other
    provisioner of the same CA isn't enough),
  - it allows client authentication,
  - its CN, a DNS SAN or an e-mail SAN is a registered administrator.

Revocation takes effect as soon as it is indexed (immediately when revoked through TinyPKI); no CRL is involved.
While the index isn't up to date, revocations may be missing from it, so nobody can sign in.
"""
import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from sqlmodel import Session, select

from .admins import cert_identities, find_admin
from .exc import TinyPKIError, TinyPKIErrorReason
from ..dbmodels.index import Certificate, Revocation
from ..dbmodels.tinypki import TinyJWKProvisioner
from ..dependencies import engine
from ..indexer import indexer


@dataclass
class ClientIdentity:
    identity: str
    common_name: Optional[str]
    serial_no: str

    def as_state(self) -> dict:
        return {"identity": self.identity, "Common Name": self.common_name, "serial_no": self.serial_no}


def _check(cert: x509.Certificate) -> ClientIdentity:
    serial = str(cert.serial_number)

    with Session(engine) as session:
        indexed = session.get(Certificate, serial)

        if not indexed or indexed.fingerprint_sha256 != cert.fingerprint(hashes.SHA256()).hex():
            raise TinyPKIError(401, TinyPKIErrorReason.CLIENT_CERT_UNKNOWN)

        if session.get(Revocation, serial):
            raise TinyPKIError(401, TinyPKIErrorReason.CLIENT_CERT_REVOKED)

        now = datetime.now(timezone.utc).replace(tzinfo=None)

        if not (indexed.time_not_before <= now <= indexed.time_not_after):
            raise TinyPKIError(401, TinyPKIErrorReason.CLIENT_CERT_EXPIRED)

        provisioners = set(session.exec(select(TinyJWKProvisioner.name)).all())

        if indexed.provisioner_name not in provisioners:
            raise TinyPKIError(401, TinyPKIErrorReason.CLIENT_CERT_FOREIGN_PROVISIONER)

        try:
            eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value

            if ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
                raise TinyPKIError(401, TinyPKIErrorReason.CLIENT_CERT_INVALID)
        except x509.ExtensionNotFound:
            pass

        identity = find_admin(session, cert_identities(cert))

    cn = next((a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)), None)

    if not identity:
        raise TinyPKIError(403, TinyPKIErrorReason.AUTH_NOT_ADMIN)

    return ClientIdentity(identity=identity, common_name=cn, serial_no=serial)


async def authenticate_client_cert(cert_der: bytes) -> ClientIdentity:
    if indexer.is_stale():
        raise TinyPKIError(503, TinyPKIErrorReason.INDEX_STALE, headers={"Retry-After": "5"})

    try:
        cert = x509.load_der_x509_certificate(cert_der)
    except ValueError:
        raise TinyPKIError(401, TinyPKIErrorReason.CLIENT_CERT_INVALID)

    try:
        return await asyncio.to_thread(_check, cert)
    except TinyPKIError as e:
        if e.reason != TinyPKIErrorReason.CLIENT_CERT_UNKNOWN:
            raise

    # may have been issued a moment ago and not indexed yet
    await indexer.index_serials_async([str(cert.serial_number)])
    return await asyncio.to_thread(_check, cert)
