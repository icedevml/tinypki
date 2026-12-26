import asyncio
import datetime
import json
import time
import traceback
from contextlib import contextmanager
from typing import Optional

from cryptography import x509
from fastapi import HTTPException
from jwcrypto import jwt
from jwcrypto.common import JWException
from sqlalchemy import update
from sqlalchemy.exc import NoResultFound
from sqlmodel import Session, select, and_, or_

from .duration import to_go_duration
from .exc import RedeemRequestError, TinyPKIError, TinyPKIErrorReason
from .features import check_invitation_enabled
from .key_spec import KeySpec
from .redeem_helpers import hash_redeem_code
from ..config import REQUIRE_CODE
from ..dbmodels.tinypki import Account, TinyInvitation, KeygenFlow, InvitationStatus
from ..indexer import indexer
from ..internal.atrest_key import create_atrest_jwk
from ..internal.invitation_logic import check_invitation_names
from ..internal.issue_pkcs12 import issue_pkcs12
from ..internal.provisioner_store import decrypt_provisioner
from ..internal.self_service import check_not_blocked
from ..middleware import app_logger
from ..stepapi.sign import sign_cert, CSR


def lock_invitation(session: Session, *, redeem_code_hash: str, account_id: Optional[int] = None,
                    code_confirmed: bool = False) -> TinyInvitation:
    """
    account_id: who signed in with an identity provider to redeem it; code_confirmed: all of the recipient's addresses and
    numbers were confirmed with one-time codes
    """
    if invitation := session.exec(
            select(TinyInvitation).where(TinyInvitation.redeem_code_hash == redeem_code_hash)).first():
        check_invitation_enabled(session, invitation)

    if REQUIRE_CODE and not code_confirmed:
        # e.g. the token is from before the installation required it
        raise TinyPKIError(403, TinyPKIErrorReason.STEPS_MISSING)

    if account_id is not None:
        # Again, and the account stays locked until the invitation is: from then on, blocking the account waits for the
        # certificate and revokes it.
        check_not_blocked(session.get(Account, account_id, populate_existing=True, with_for_update=True))

    # perform optimistic update and check if we've succeeded
    # if not, then it will mean a race condition
    result = session.exec(
        update(TinyInvitation)
        .where(and_(
            TinyInvitation.redeem_code_hash == redeem_code_hash,
            TinyInvitation.expires_at > datetime.datetime.now(datetime.timezone.utc),
            TinyInvitation.status == InvitationStatus.OPENED
        ))
        .values(status=InvitationStatus.LOCKED, account_id=account_id)
        # only the database decides; the commit below expires the invitation that was loaded above
        .execution_options(synchronize_session=False)
    )
    session.commit()

    if result.rowcount != 1:
        raise TinyPKIError(status_code=403, reason=TinyPKIErrorReason.REDEEM_CODE_EXPIRED)

    return session.exec(
        select(TinyInvitation)
        .where(TinyInvitation.redeem_code_hash == redeem_code_hash)
    ).one()


def unlock_invitation(session: Session, invitation: TinyInvitation) -> None:
    """Give back an invitation that lock_invitation() took, so that it can be redeemed again."""
    session.exec(
        update(TinyInvitation)
        .where(and_(
            TinyInvitation.redeem_code_hash == invitation.redeem_code_hash,
            TinyInvitation.status == InvitationStatus.LOCKED
        ))
        .values(status=InvitationStatus.OPENED)
    )
    session.commit()


def fail_invitation(session: Session, invitation: TinyInvitation, error: str) -> None:
    session.rollback()
    session.exec(
        update(TinyInvitation)
        .where(TinyInvitation.redeem_code_hash == invitation.redeem_code_hash)
        .values(status=InvitationStatus.EXCEPTION, error_message=error)
    )
    session.commit()


@contextmanager
def redeeming(session: Session, invitation: TinyInvitation):
    """
    What becomes of a locked invitation when redeeming it fails:

      - a request that can't be used with this invitation (RedeemRequestError: wrong flow, unacceptable CSR) and
        errors that pass (503: Step CA's administrators can't be read at the moment) leave it as it was, to be
        redeemed again;
      - anything else marks it as failed, with the error for the administrator to see.
    """
    try:
        yield
    except RedeemRequestError as e:
        unlock_invitation(session, invitation)
        raise TinyPKIError(400, TinyPKIErrorReason.INVALID_REQUEST, str(e))
    except TinyPKIError as e:
        if e.status_code == 503:
            unlock_invitation(session, invitation)
            raise

        fail_invitation(session, invitation, f"{e.reason.name}: {e.message}")
        raise TinyPKIError(status_code=500, reason=TinyPKIErrorReason.CERT_ISSUANCE_ERROR)
    except Exception:  # noqa
        tb = traceback.format_exc()
        traceback.print_exc()
        fail_invitation(session, invitation, tb)
        raise TinyPKIError(status_code=500, reason=TinyPKIErrorReason.CERT_ISSUANCE_ERROR)


def decrypt_invitation_jwk_provisioner(invitation: TinyInvitation):
    if not invitation.blueprint.jwk_provisioner:
        raise TinyPKIError(status_code=500, reason=TinyPKIErrorReason.NO_SUCH_JWK_PROVISIONER)

    return decrypt_provisioner(invitation.blueprint.jwk_provisioner.provisioner_jwe)


async def do_redeem_code(
        *,
        session: Session,
        their_redeem_code_hash: str,
        pkcs12_password: str,
        account_id: Optional[int] = None,
        code_confirmed: bool = False,
):
    invitation = lock_invitation(session, redeem_code_hash=their_redeem_code_hash, account_id=account_id,
                                 code_confirmed=code_confirmed)

    with redeeming(session, invitation):
        if invitation.blueprint.keygen_flow != KeygenFlow.SERVER_SIDE:
            raise RedeemRequestError("This invitation's key has to be generated by its recipient. Enter the code "
                                     "again to start over.")

        provisioner = decrypt_invitation_jwk_provisioner(invitation)

        await check_invitation_names(session, invitation.subject_common_name, invitation.subject_alt_names,
                                     invitation.grants_role)
        csr = CSR(cn=invitation.subject_common_name, sans=invitation.subject_alt_names)
        # in a thread: an RSA key takes up to a second, during which nobody else would get an answer
        await asyncio.to_thread(csr.generate, KeySpec.from_string(invitation.blueprint.key_algorithm))

        sign_res = await sign_cert(
            provisioner=provisioner,
            csr_pem=csr.csr_pem_bytes.decode("ascii"),
            cn=invitation.subject_common_name,
            sans=invitation.subject_alt_names,
            not_before=invitation.blueprint.not_before,
            not_after=to_go_duration(invitation.not_after),
            template_data=dict()
        )
        cert: x509.Certificate = sign_res["cert"]

        session.exec(
            update(TinyInvitation)
            .where(TinyInvitation.redeem_code_hash == invitation.redeem_code_hash)
            .values(status=InvitationStatus.ISSUED, serial_no=str(cert.serial_number),
                    keygen_flow=KeygenFlow.SERVER_SIDE)
        )
        session.commit()

        res = issue_pkcs12(sign_res, csr.private_key, pkcs12_password)

    await indexer.index_issued(str(cert.serial_number))
    return res


def find_invitation(session: Session, redeem_code: str):
    their_redeem_code_hash = hash_redeem_code(redeem_code)

    try:
        out = session.exec(
            select(TinyInvitation)
            .where(and_(
                TinyInvitation.redeem_code_hash == their_redeem_code_hash,
                TinyInvitation.expires_at > datetime.datetime.now(datetime.timezone.utc),
                or_(
                    TinyInvitation.status == InvitationStatus.CREATED,
                    TinyInvitation.status == InvitationStatus.OPENED
                )
            ))
        ).one()
    except NoResultFound:
        raise TinyPKIError(403, TinyPKIErrorReason.REDEEM_CODE_EXPIRED)

    # update status to "OPENED" only if the current status is "CREATED"
    session.exec(
        update(TinyInvitation)
        .where(and_(
            TinyInvitation.redeem_code_hash == out.redeem_code_hash,
            TinyInvitation.status == InvitationStatus.CREATED
        ))
        .values(status=InvitationStatus.OPENED)
    )
    session.commit()
    return out


def create_api_redeem_token(invitation: TinyInvitation, flow: str, pkcs12_password: Optional[str] = None,
                            account_id: Optional[int] = None, code_confirmed: bool = False):
    """account_id and code_confirmed: see lock_invitation()"""
    key = create_atrest_jwk()

    if flow not in ["invite-redeem-server-side", "invite-redeem-client-side"]:
        raise ValueError("Invalid flow.")

    plaintext_to_enc = {
        "redeem_code_hash": invitation.redeem_code_hash,
        "account_id": account_id,
        "code_confirmed": code_confirmed,
        "iat": int(time.time()),
        "nbf": int(time.time()),
        "exp": int(time.time()) + 60 * 15,
        "aud": flow
    }

    if flow == "invite-redeem-server-side":
        plaintext_to_enc.update({"pkcs12_password": pkcs12_password})

    protected_hdr = {
        "alg": "A256GCMKW",
        "enc": "A256GCM",
        "kid": key["kid"],
    }

    token_obj = jwt.JWT(header=protected_hdr, claims=plaintext_to_enc)
    token_obj.make_encrypted_token(key=key)
    return token_obj.serialize()


def read_api_redeem_token(session: Session, value: str, flow: str) -> dict:
    """Claims of a token from create_api_redeem_token()."""
    # None: must be there, and is compared with the time. jwcrypto doesn't do that by itself if there are check_claims
    token = jwt.JWT(algs=["A256GCMKW", "A256GCM"], check_claims={"aud": flow, "exp": None, "nbf": None})

    try:
        token.deserialize(value, key=create_atrest_jwk())
    except jwt.JWTExpired:
        raise HTTPException(401, "Too much time has passed. Start over.")
    except (JWException, ValueError) as e:  # ValueError: not a token at all
        # anybody can send these, so no traceback
        app_logger.warning("Invalid redeem token", error=type(e).__name__)
        raise HTTPException(401, "Invalid token.")

    claims = json.loads(token.claims)

    if claims.get("account_id") is not None:
        # may have been blocked since it signed in
        check_not_blocked(session.get(Account, claims["account_id"]))

    return claims
