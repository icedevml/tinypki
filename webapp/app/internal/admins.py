"""Panel administrators: identities matched against client certificates."""
from datetime import datetime
from typing import Iterable, Optional

from cryptography import x509
from cryptography.x509.oid import NameOID
from sqlalchemy import or_, func
from sqlmodel import Session, select

from .exc import TinyPKIError, TinyPKIErrorReason
from ..dbmodels.index import Certificate, Revocation
from ..dbmodels.tinypki import TinyAdmin, TinyJWKProvisioner


def normalize_identity(identity: str) -> str:
    return identity.strip().lower()


def cert_identities(cert: x509.Certificate) -> list[str]:
    """Names a certificate can act as: its CN, DNS SANs and e-mail SANs (like Step CA does for its admins)."""
    names = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]

    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names += san.get_values_for_type(x509.DNSName) + san.get_values_for_type(x509.RFC822Name)
    except x509.ExtensionNotFound:
        pass

    return [normalize_identity(n) for n in names if isinstance(n, str) and n.strip()]


def invitation_identities(cn: Optional[str], sans: list[str]) -> list[str]:
    """Same as cert_identities(), for an invitation (SANs in TinyPKI's type:value notation)."""
    names = [cn] if cn else []
    names += [v.partition(":")[2] for v in sans if v.partition(":")[0] in ("dns", "email")]
    return [normalize_identity(n) for n in names if n and n.strip()]


def find_admin(session: Session, identities: Iterable[str]) -> Optional[str]:
    identities = list(identities)

    if not identities:
        return None

    found = set(session.exec(select(TinyAdmin.identity).where(TinyAdmin.identity.in_(identities))).all())
    return next((i for i in identities if i in found), None)


def list_admins(session: Session) -> list[TinyAdmin]:
    return list(session.exec(select(TinyAdmin).order_by(TinyAdmin.created_at)).all())


def add_admin(session: Session, identity: str, created_by: Optional[str]) -> TinyAdmin:
    identity = normalize_identity(identity)
    admin = session.get(TinyAdmin, identity)

    if admin:
        return admin

    admin = TinyAdmin(identity=identity, created_by=created_by)
    session.add(admin)
    session.commit()
    session.refresh(admin)
    return admin


def get_removable_admin(session: Session, identity: str) -> TinyAdmin:
    admin = session.get(TinyAdmin, normalize_identity(identity))

    if not admin:
        raise TinyPKIError(404, TinyPKIErrorReason.OBJECT_NOT_FOUND)

    if session.exec(select(func.count()).select_from(TinyAdmin)).one() <= 1:
        raise TinyPKIError(400, TinyPKIErrorReason.LAST_ADMIN)

    return admin


def remove_admin(session: Session, identity: str) -> None:
    session.delete(get_removable_admin(session, identity))
    session.commit()


def admin_certificates(session: Session, identity: str, now: datetime) -> list[Certificate]:
    """
    Unexpired, unrevoked certificates from TinyPKI's provisioners that client_auth would accept for the identity:
    the ones whose CN, a DNS SAN or an e-mail SAN equals it.
    """
    identity = normalize_identity(identity)
    provisioners = session.exec(select(TinyJWKProvisioner.name)).all()
    # as it appears in Certificate.subject_name, where special characters are escaped
    in_subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, identity)]).rfc4514_string()[len("CN="):].lower()

    # the database only narrows the candidates down, the certificates themselves decide
    candidates = session.exec(
        select(Certificate)
        .outerjoin(Revocation, Revocation.serial_no == Certificate.serial_no)
        .where(
            Revocation.serial_no.is_(None),
            Certificate.time_not_after > now,
            Certificate.provisioner_name.in_(provisioners),
            or_(
                func.strpos(func.lower(func.coalesce(Certificate.subject_name, "")), in_subject) > 0,
                func.strpos(func.lower(func.array_to_string(Certificate.subject_alt_names, " ")), identity) > 0,
            )
        )
        .order_by(Certificate.time_not_before.desc())
    ).all()

    return [c for c in candidates
            if identity in cert_identities(x509.load_pem_x509_certificate(c.cert_pem.encode("ascii")))]
