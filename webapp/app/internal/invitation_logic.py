import datetime
from typing import Optional

import psycopg2
from sqlalchemy import update
from sqlalchemy.exc import IntegrityError, NoResultFound
from sqlmodel import Session, delete, and_, or_

from ..dbmodels.tinypki import TinyInvitation, TinyBlueprint, InvitationStatus
from ..internal.admins import admin_certificates, invitation_identities, find_admin, add_admin, forget_unused_admin
from ..internal.reserved_names import is_reserved
from ..internal.duration import parse_go_duration
from ..internal.exc import TinyPKIError, TinyPKIErrorReason
from ..internal.redeem_helpers import make_redeem_code, hash_redeem_code
from ..internal.util import make_submit_nonce
from ..stepapi.provisioner import get_provisioner_record


async def check_invitation_names(session: Session, cn: Optional[str], sans: list[str], grants_admin: bool) -> list[str]:
    """
    Refuse reserved names, names of administrators in non-administrator invitations, and administrator
    invitations without a usable identity. Returns the invitation's identities.
    """
    if await is_reserved(cn, *[v.partition(":")[2] for v in sans]):
        raise TinyPKIError(400, TinyPKIErrorReason.NAME_RESERVED)

    identities = invitation_identities(cn, sans)

    if grants_admin:
        if not identities:
            raise TinyPKIError(400, TinyPKIErrorReason.ADMIN_INVITATION_WITHOUT_IDENTITY)
    elif find_admin(session, identities):
        raise TinyPKIError(400, TinyPKIErrorReason.NAME_IS_ADMIN)

    return identities


async def create_invitation(
        session: Session,
        blueprint: TinyBlueprint,
        not_after_days: int,
        cn: Optional[str],
        sans: list[str],
        *,
        grants_admin: bool = False,
        created_by: Optional[str] = None,
        invitation_validity_days: Optional[int] = None,
) -> tuple[TinyInvitation, str]:
    """
    Returns (invitation_obj, plaintext_redeem_code). With grants_admin=True the invitation's identity (its CN,
    or else the first DNS/e-mail SAN) is registered as a panel administrator. The blueprint's invitation validity
    is used unless invitation_validity_days is given.
    """
    identities = await check_invitation_names(session, cn, sans, grants_admin)

    if grants_admin and not find_admin(session, identities[:1]):
        # Certificates are administrators by their name alone. Ones issued before the name became an administrator's
        # (to someone else, or to an administrator removed since) must not turn into administrator certificates.
        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)

        if existing := admin_certificates(session, identities[0], now):
            raise TinyPKIError(
                409, TinyPKIErrorReason.ADMIN_NAME_HAS_CERTIFICATES,
                f"{TinyPKIErrorReason.ADMIN_NAME_HAS_CERTIFICATES.value} "
                f"Serial numbers: {', '.join(c.serial_no for c in existing[:5])}{', ...' if len(existing) > 5 else ''}")

    redeem_code = make_redeem_code()
    redeem_code_hash = hash_redeem_code(redeem_code)

    expires_at = datetime.datetime.now(datetime.timezone.utc) \
                 + datetime.timedelta(days=invitation_validity_days or blueprint.invitation_validity_days)

    provisioner = await get_provisioner_record(blueprint.provisioner_name)
    if not provisioner:
        raise TinyPKIError(404, TinyPKIErrorReason.NO_SUCH_JWK_PROVISIONER)

    max_cert_duration_s = parse_go_duration(
        provisioner.get("claims", {}).get("maxTLSCertDuration", "24h"))
    if max_cert_duration_s < not_after_days * 24 * 60 * 60:
        raise TinyPKIError(400, TinyPKIErrorReason.UNACCEPTABLE_CERT_DURATION)

    obj = TinyInvitation(
        blueprint_name=blueprint.name,
        submit_nonce=make_submit_nonce(),
        redeem_code_hash=redeem_code_hash,
        subject_common_name=cn,
        subject_alt_names=sans,
        not_after_days=not_after_days,
        expires_at=expires_at,
        status=InvitationStatus.CREATED,
        serial_no=None,
        grants_admin=grants_admin,
    )

    try:
        session.add(obj)
        session.commit()
        session.refresh(obj)
    except IntegrityError as e:
        if isinstance(e.orig, psycopg2.errors.UniqueViolation):
            raise TinyPKIError(400, TinyPKIErrorReason.INVITATION_ALREADY_CREATED)
        raise

    if grants_admin:
        add_admin(session, identities[0], created_by)

    return obj, redeem_code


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

    if invitation.grants_admin:
        # the name was registered as an administrator when the invitation was created
        identities = invitation_identities(invitation.subject_common_name, invitation.subject_alt_names)
        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)

        if identities:
            forget_unused_admin(session, identities[0], now)
