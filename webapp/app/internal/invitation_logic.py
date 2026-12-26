import datetime
from typing import Callable, Optional

import psycopg2
from sqlalchemy import update
from sqlalchemy.exc import IntegrityError, NoResultFound
from sqlmodel import Session, and_, or_, select

from ..dbmodels.tinypki import AdminRole, TinyInvitation, TinyBlueprint, InvitationStatus
from ..internal.admins import admin_certificates, invitation_identities, find_admin, add_admin, forget_unused_admin, \
    list_serials, sign_in_provisioners
from ..internal.reserved_names import is_reserved
from ..internal.duration import parse_duration
from ..internal.exc import TinyPKIError, TinyPKIErrorReason
from ..internal.san_utils import canonical_san
from ..internal.step_ca_config import X509_DEFAULTS
from ..internal.redeem_helpers import make_redeem_code, hash_redeem_code
from ..internal.util import make_submit_nonce
from ..stepapi.provisioner import get_provisioner_record


# Upper bound of a Common Name in RFC 5280 (ub-common-name). It means characters, but cryptography, which makes the CSRs, counts
# bytes, of which letters outside of ASCII have more than one
MAX_COMMON_NAME = 64


async def check_invitation_names(session: Session, cn: Optional[str], sans: list[str],
                                 grants_role: Optional[AdminRole]) -> list[str]:
    """
    Refuse reserved names, names of panel users in invitations that aren't to the panel, and invitations to the panel
    without a usable identity. Returns the invitation's identities.
    """
    if await is_reserved(cn, *[v.partition(":")[2] for v in sans]):
        raise TinyPKIError(400, TinyPKIErrorReason.NAME_RESERVED)

    identities = invitation_identities(cn, sans)

    if grants_role:
        if not identities:
            raise TinyPKIError(400, TinyPKIErrorReason.ADMIN_INVITATION_WITHOUT_IDENTITY)
    elif find_admin(session, identities):
        raise TinyPKIError(400, TinyPKIErrorReason.NAME_IS_ADMIN)

    return identities


async def create_invitation(
        session: Session,
        blueprint: TinyBlueprint,
        not_after: str,
        cn: Optional[str],
        sans: list[str],
        *,
        created_by: Optional[str] = None,
        invitation_validity: Optional[str] = None,
        before_adding: Optional[Callable[[], None]] = None,
        status: InvitationStatus = InvitationStatus.CREATED,
        **details,
) -> tuple[TinyInvitation, str]:
    """
    Returns (invitation_obj, plaintext_redeem_code). If the blueprint grants access to the panel, the invitation's
    identity (its CN, or else the first DNS/e-mail SAN) is registered as a panel user.
    The blueprint's invitation validity is used unless invitation_validity is given. `details` are other fields of
    TinyInvitation. before_adding() can refuse the invitation; it's called in the transaction that adds it, so what it locks
    stays locked until then.
    """
    grants_role = blueprint.grants_role

    if cn and len(cn.encode()) > MAX_COMMON_NAME:
        raise TinyPKIError(400, TinyPKIErrorReason.INVALID_REQUEST,
                           f"The Common Name can't be longer than {MAX_COMMON_NAME} characters. Letters outside of ASCII count as 2 or more.")

    if cn and not sans and not cn.isascii():
        # Step CA then makes a DNS name of the Common Name, which can't contain them, and issues nothing
        raise TinyPKIError(400, TinyPKIErrorReason.INVALID_REQUEST,
                           "A Common Name with letters outside of ASCII needs a Subject Alternative Name next to it.")

    # a CSR with the same name twice is refused
    sans = list(dict.fromkeys(canonical_san(san) for san in sans))
    identities = await check_invitation_names(session, cn, sans, grants_role)

    if grants_role and blueprint.provisioner_name not in sign_in_provisioners(session):
        raise TinyPKIError(400, TinyPKIErrorReason.PROVISIONER_WITHOUT_SIGN_IN)

    user = find_admin(session, identities[:1]) if grants_role else None

    if user and user.role is not grants_role:
        raise TinyPKIError(409, TinyPKIErrorReason.PANEL_ROLE_DIFFERS)

    if grants_role and not user:
        # Certificates are administrators by their name alone. Ones issued before the name became an administrator's
        # (to someone else, or to an administrator removed since) must not turn into administrator certificates.
        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)

        if existing := admin_certificates(session, identities[0], now):
            raise TinyPKIError(
                409, TinyPKIErrorReason.ADMIN_NAME_HAS_CERTIFICATES,
                f"{TinyPKIErrorReason.ADMIN_NAME_HAS_CERTIFICATES.value} "
                f"{list_serials(existing)}")

        # nobody by this name is an administrator now, so an older invitation is one of an administrator removed since
        cancel_admin_invitations(session, identities[0], now)

    redeem_code = make_redeem_code()
    redeem_code_hash = hash_redeem_code(redeem_code)

    expires_at = datetime.datetime.now(datetime.timezone.utc) \
                 + datetime.timedelta(seconds=parse_duration(invitation_validity or blueprint.invitation_validity))

    provisioner = await get_provisioner_record(blueprint.provisioner_name)
    if not provisioner:
        raise TinyPKIError(404, TinyPKIErrorReason.NO_SUCH_JWK_PROVISIONER)

    claims = provisioner.get("claims") or {}
    shortest = claims.get("minTLSCertDuration") or X509_DEFAULTS["min"]
    longest = claims.get("maxTLSCertDuration") or X509_DEFAULTS["max"]

    if not parse_duration(shortest) <= parse_duration(not_after) <= parse_duration(longest):
        raise TinyPKIError(400, TinyPKIErrorReason.UNACCEPTABLE_CERT_DURATION,
                           f"{TinyPKIErrorReason.UNACCEPTABLE_CERT_DURATION.value} It allows {shortest} to {longest}.")

    if before_adding:
        before_adding()

    obj = TinyInvitation(
        blueprint_name=blueprint.name,
        submit_nonce=make_submit_nonce(),
        redeem_code_hash=redeem_code_hash,
        subject_common_name=cn,
        subject_alt_names=sans,
        not_after=not_after,
        expires_at=expires_at,
        status=status,
        serial_no=None,
        grants_role=grants_role,
        created_by=created_by,
        **details,
    )

    try:
        session.add(obj)
        session.commit()
        session.refresh(obj)
    except IntegrityError as e:
        if isinstance(e.orig, psycopg2.errors.UniqueViolation):
            raise TinyPKIError(400, TinyPKIErrorReason.INVITATION_ALREADY_CREATED)
        raise

    if grants_role:
        add_admin(session, identities[0], grants_role, created_by)

    return obj, redeem_code


def cancel_admin_invitations(session: Session, identity: str, now: datetime.datetime) -> list[int]:
    """
    Delete the invitations to the panel that could still be redeemed for a certificate with this name. Otherwise their
    codes would give access to whoever has them as soon as the name becomes an administrator's again. Returns their ids.
    """
    pending = session.exec(select(TinyInvitation).where(
        TinyInvitation.grants_role.is_not(None),
        TinyInvitation.status.in_([InvitationStatus.CREATED, InvitationStatus.OPENED]),
    )).all()
    names = {i.id: invitation_identities(i.subject_common_name, i.subject_alt_names) for i in pending}
    matching = [id_ for id_, identities in names.items() if identity in identities]

    if not matching:
        return []

    cancelled = list(session.exec(
        update(TinyInvitation)
        .where(and_(
            TinyInvitation.id.in_(matching),
            # not the ones redeemed in the meantime
            TinyInvitation.status.in_([InvitationStatus.CREATED, InvitationStatus.OPENED]),
        ))
        .values(status=InvitationStatus.DELETED)
        .returning(TinyInvitation.id)
    ).scalars().all())
    session.commit()

    # an invitation may name this identity only among its SANs and stand for another one
    for other in {names[id_][0] for id_ in cancelled} - {identity}:
        forget_unused_admin(session, other, now)

    return cancelled


async def get_deletable_invitation(
        session: Session,
        invitation_id: int
) -> TinyInvitation:
    try:
        invitation = session.get_one(TinyInvitation, invitation_id)
    except NoResultFound:
        raise TinyPKIError(404, TinyPKIErrorReason.OBJECT_NOT_FOUND)

    if invitation.status not in (InvitationStatus.CREATED, InvitationStatus.OPENED):
        raise TinyPKIError(400, TinyPKIErrorReason.UNABLE_TO_DELETE_RESOURCE_HAS_DEPENDENCIES)

    return invitation


async def delete_invitation(
        session: Session,
        invitation_id: int,
) -> None:
    invitation = await get_deletable_invitation(session, invitation_id)

    result = session.exec(
        update(TinyInvitation)
        .where(
            and_(
                TinyInvitation.id == invitation_id,
                or_(
                    TinyInvitation.status == InvitationStatus.CREATED,
                    TinyInvitation.status == InvitationStatus.OPENED,
                )
            )
        )
        .values(status=InvitationStatus.DELETED)
    )
    session.commit()

    if result.rowcount != 1:
        # redeemed in the meantime
        raise TinyPKIError(400, TinyPKIErrorReason.UNABLE_TO_DELETE_RESOURCE_HAS_DEPENDENCIES)

    if invitation.grants_role:
        # the name was registered as a panel user when the invitation was created
        identities = invitation_identities(invitation.subject_common_name, invitation.subject_alt_names)
        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)

        if identities:
            forget_unused_admin(session, identities[0], now)
