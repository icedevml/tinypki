"""Users of the panel (administrators and operators): identities matched against client certificates."""
from datetime import datetime
from typing import Iterable, Optional

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from sqlalchemy import true
from sqlmodel import Session, select

from .exc import TinyPKIError, TinyPKIErrorReason
from ..dbmodels.index import Certificate, Revocation
from ..dbmodels.tinypki import AdminRole, InvitationStatus, TinyAdmin, TinyInvitation, TinyJWKProvisioner


def normalize_identity(identity: str) -> str:
    return identity.strip().lower()


def _normalized(names: Iterable) -> list[str]:
    return [normalize_identity(n) for n in names if isinstance(n, str) and n.strip()]


def _alt_names(cert: x509.Certificate) -> tuple[list[str], list[str]]:
    """DNS names and e-mail addresses."""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return [], []

    return san.get_values_for_type(x509.DNSName), san.get_values_for_type(x509.RFC822Name)


def cert_identities(cert: x509.Certificate) -> list[str]:
    """
    Names a certificate can act as: its DNS SANs and e-mail SANs. Never the CN, which is only for showing: it has no type, so
    a username or a full name there could pass for somebody's e-mail address or for a host. For the same reason, a SAN that
    looks like the other type doesn't count. TinyPKI doesn't issue any, but another provisioner's template could.
    """
    dns, emails = _alt_names(cert)
    return _normalized([n for n in dns if "@" not in n] + [n for n in emails if "@" in n])


def cert_names(cert: x509.Certificate) -> list[str]:
    """
    The CN and all DNS and e-mail SANs, for refusing names: Step CA recognizes its administrators by the CN too, and nobody
    should be shown under somebody else's name.
    """
    dns, emails = _alt_names(cert)
    return _normalized([a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)] + dns + emails)


def invitation_identities(sans: list[str]) -> list[str]:
    """Same as cert_identities(), for an invitation (SANs in TinyPKI's type:value notation, in the order they were given)."""
    return _normalized(v.partition(":")[2] for v in sans if v.partition(":")[0] in ("dns", "email"))


def invitation_names(cn: Optional[str], sans: list[str]) -> list[str]:
    """Same as cert_names(), for an invitation."""
    return _normalized([cn]) + invitation_identities(sans)


def primary_name(identities: Iterable[str], serial_no: str) -> str:
    """Who a certificate's owner is, in one name: the first e-mail address, or else the first DNS name."""
    identities = list(identities)
    return next((i for i in identities if "@" in i), None) or next(iter(identities), serial_no)


def find_admin(session: Session, identities: Iterable[str]) -> Optional[TinyAdmin]:
    """The panel user with the first of the names that belongs to one."""
    identities = list(identities)

    if not identities:
        return None

    found = {a.identity: a for a in session.exec(select(TinyAdmin).where(TinyAdmin.identity.in_(identities))).all()}
    return next((found[i] for i in identities if i in found), None)


def is_panel_certificate(session: Session, cert: Certificate) -> bool:
    """Whether a certificate has the name of a panel user."""
    return bool(find_admin(session, cert_identities(x509.load_pem_x509_certificate(cert.cert_pem.encode("ascii")))))


def list_admins(session: Session) -> list[TinyAdmin]:
    return list(session.exec(select(TinyAdmin).order_by(TinyAdmin.created_at)).all())


def add_admin(session: Session, identity: str, role: AdminRole, created_by: Optional[str]) -> TinyAdmin:
    identity = normalize_identity(identity)
    admin = session.get(TinyAdmin, identity)

    if admin:
        return admin

    admin = TinyAdmin(identity=identity, role=role, created_by=created_by)
    session.add(admin)
    session.commit()
    session.refresh(admin)
    return admin


def get_removable_admin(session: Session, identity: str, now: datetime) -> TinyAdmin:
    """
    The last administrator who can still sign in can't be removed (or become an operator). Identities without a valid
    certificate (an invitation that hasn't been redeemed, expired or revoked certificates) don't count as such.
    """
    admin = session.get(TinyAdmin, normalize_identity(identity))

    if not admin:
        raise TinyPKIError(404, TinyPKIErrorReason.OBJECT_NOT_FOUND)

    if admin.role is not AdminRole.ADMIN:
        return admin

    others = [a for a in list_admins(session) if a.role is AdminRole.ADMIN and a.identity != admin.identity]

    if not others:
        raise TinyPKIError(400, TinyPKIErrorReason.LAST_ADMIN)

    certificates = certificates_by_identity(session, [admin.identity, *(a.identity for a in others)], now)

    if certificates[admin.identity] and not any(certificates[a.identity] for a in others):
        raise TinyPKIError(400, TinyPKIErrorReason.LAST_ADMIN,
                           "The last administrator with a valid certificate can't be removed: nobody could sign in "
                           "to TinyPKI any more.")

    return admin


def set_role(session: Session, identity: str, role: AdminRole, now: datetime) -> TinyAdmin:
    """Applies at once to all certificates and pending invitations of the user."""
    admin = session.get(TinyAdmin, normalize_identity(identity))

    if admin and admin.role is role:
        return admin

    admin = get_removable_admin(session, identity, now)
    admin.role = role
    session.add(admin)
    session.commit()
    session.refresh(admin)
    return admin


def remove_admin(session: Session, identity: str, now: datetime) -> None:
    session.delete(get_removable_admin(session, identity, now))
    session.commit()


def forget_unused_admin(session: Session, identity: str, now: datetime) -> bool:
    """
    Remove a panel user that nothing stands for any more: no valid certificate and no invitation that could still be
    redeemed. Used when an invitation to the panel is deleted, so that the name doesn't stay registered without
    anybody being able to use it.
    """
    identity = normalize_identity(identity)
    admin = session.get(TinyAdmin, identity)

    if not admin or admin_certificates(session, identity, now):
        return False

    pending = session.exec(select(TinyInvitation).where(
        TinyInvitation.grants_role.is_not(None),
        TinyInvitation.status.in_([InvitationStatus.CREATED, InvitationStatus.OPENED]),
        TinyInvitation.expires_at > now,
    )).all()

    if any(invitation_identities(i.subject_alt_names)[:1] == [identity] for i in pending):
        return False

    session.delete(admin)
    session.commit()
    return True


def _searchable(value: str) -> str:
    """Lower case, and without the escaping that Certificate.subject_name has around special characters."""
    return value.lower().replace("\\", "").replace("\0", "00")


def sign_in_provisioners(session: Session) -> list[str]:
    """Provisioners whose certificates can sign in to the panel."""
    return list(session.exec(select(TinyJWKProvisioner.name).where(
        TinyJWKProvisioner.allows_sign_in == True)).all())  # noqa: E712


def certificates_by_identity(session: Session, identities: Iterable[str], now: datetime, *,
                             provisioners: Optional[Iterable[str]] = None, any_provisioner: bool = False,
                             include_revoked: bool = False,
                             include_common_names: bool = False) -> dict[str, list[Certificate]]:
    """
    For each identity, the unexpired, unrevoked certificates that client_auth would accept for it: the ones with a DNS SAN or
    an e-mail SAN that equals it, from the given provisioners (default: the ones allowed for signing in). Newest first.
    With include_common_names, also the ones whose CN equals it, which doesn't give them access to anything of TinyPKI's.

    Names are compared here and not by the database, whose lower() depends on its locale (with "C", it leaves
    letters other than A-Z as they are).
    """
    found = {normalize_identity(i): [] for i in identities}
    names_of = cert_names if include_common_names else cert_identities
    searched = [_searchable(i) for i in found]
    provisioners = sign_in_provisioners(session) if provisioners is None else list(provisioners)

    rows = session.exec(
        select(Certificate.serial_no, Certificate.subject_name, Certificate.subject_alt_names)
        .outerjoin(Revocation, Revocation.serial_no == Certificate.serial_no)
        .where(
            true() if include_revoked else Revocation.serial_no.is_(None),
            Certificate.time_not_after > now,
            true() if any_provisioner else Certificate.provisioner_name.in_(provisioners),
        )
    ).all()

    # the names in the index only narrow the candidates down, the certificates themselves decide
    candidates = []

    for serial_no, subject_name, sans in rows:
        names = _searchable("\n".join([subject_name or "", *(sans or [])]))

        if any(i in names for i in searched):
            candidates.append(serial_no)

    for cert in session.exec(select(Certificate).where(Certificate.serial_no.in_(candidates))
                             .order_by(Certificate.time_not_before.desc())).all():
        for name in set(names_of(x509.load_pem_x509_certificate(cert.cert_pem.encode("ascii")))):
            if name in found:
                found[name].append(cert)

    return found


def admin_certificates(session: Session, identity: str, now: datetime) -> list[Certificate]:
    """certificates_by_identity() for one identity."""
    return certificates_by_identity(session, [identity], now)[normalize_identity(identity)]


def list_serials(certificates: Iterable[Certificate]) -> str:
    """For error messages."""
    serials = list(dict.fromkeys(c.serial_no for c in certificates))
    return f"Serial numbers: {', '.join(serials[:5])}{', ...' if len(serials) > 5 else ''}"


def check_not_last_sign_in_provisioner(session: Session, name: str, now: datetime) -> None:
    """Refuse to take the permission to sign in from a provisioner if no administrator could sign in afterwards."""
    administrators = [a.identity for a in list_admins(session) if a.role is AdminRole.ADMIN]
    certificates = certificates_by_identity(session, administrators, now)

    if {c.provisioner_name for certs in certificates.values() for c in certs} == {name}:
        raise TinyPKIError(409, TinyPKIErrorReason.LAST_SIGN_IN_PROVISIONER)


def administrators_certificates(session: Session, provisioner: str, now: datetime) -> list[Certificate]:
    """Valid certificates of one provisioner with names of panel users."""
    certificates = certificates_by_identity(session, [a.identity for a in list_admins(session)], now,
                                            provisioners=[provisioner])
    return [c for certs in certificates.values() for c in certs]


def set_sign_in(session: Session, provisioner: TinyJWKProvisioner, allowed: bool, now: datetime) -> None:
    """
    Allow or forbid signing in with certificates of a provisioner. Certificates issued through it before, with a name
    that happens to be an administrator's, must not turn into administrator certificates.
    """
    if provisioner.allows_sign_in == allowed:
        return

    if not allowed:
        check_not_last_sign_in_provisioner(session, provisioner.name, now)
    elif existing := administrators_certificates(session, provisioner.name, now):
        raise TinyPKIError(409, TinyPKIErrorReason.ADMIN_NAME_HAS_CERTIFICATES,
                           "Valid certificates with names of administrators were issued through this provisioner and "
                           f"would become administrator certificates. Revoke them first. {list_serials(existing)}")

    provisioner.allows_sign_in = allowed
    session.add(provisioner)
    session.commit()


def check_step_admin_name(session: Session, subject: str, provisioner: str, now: datetime) -> None:
    """
    Step CA recognizes its administrators by the name in a certificate and its provisioner, whenever it was issued.
    It doesn't check whether the certificate is revoked, so revoked ones count too.
    """
    existing = [c for c in certificates_by_identity(session, [subject], now, provisioners=[provisioner],
                                                    include_revoked=True, include_common_names=True)[normalize_identity(subject)]
                if allows_client_auth(x509.load_pem_x509_certificate(c.cert_pem.encode("ascii")))]

    if existing:
        until = max(c.time_not_after for c in existing)
        raise TinyPKIError(
            409, TinyPKIErrorReason.STEP_ADMIN_NAME_HAS_CERTIFICATES,
            f"{TinyPKIErrorReason.STEP_ADMIN_NAME_HAS_CERTIFICATES.value} The last one expires on "
            f"{until:%Y-%m-%d %H:%M} UTC. {list_serials(existing)}")


def allows_client_auth(cert: x509.Certificate) -> bool:
    try:
        return ExtendedKeyUsageOID.CLIENT_AUTH in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return True
