"""Revoking the certificates that accounts of identity providers have obtained."""
import asyncio

import httpx
from sqlmodel import Session, select

from .admins import is_panel_certificate
from .enrollment import utc_now
from .exc import NoDefaultProvisioner, RevokeReqStalledError, TinyPKIError, TinyPKIErrorReason
from .self_service import account_certificates
from .x509_revoke import common_revoke
from ..dbmodels.index import Certificate
from ..dbmodels.tinypki import InvitationStatus, TinyInvitation
from ..middleware import app_logger
from ..stepapi.revoke import CertAlreadyRevokedError, RevocationReason

# what revoke_account_certificates() can answer, for the API's documentation
REVOCATION_ERRORS = (
    (404, TinyPKIErrorReason.NO_DEFAULT_PROVISIONER),
    (500, TinyPKIErrorReason.REVOKE_REQ_STALLED),
    (502, TinyPKIErrorReason.REVOKE_GENERIC_ERR),
)


def _valid_certificates(session: Session, account_ids: list[int]) -> list[Certificate]:
    return [c for certs in account_certificates(session, account_ids, utc_now()).values() for c in certs]


def split_by_panel_access(session: Session, account_ids: list[int]) -> tuple[list[str], list[str]]:
    """Serial numbers of the accounts' valid certificates: ordinary ones, and ones with the name of a panel user."""
    ordinary, panel = [], []

    for cert in _valid_certificates(session, account_ids):
        (panel if is_panel_certificate(session, cert) else ordinary).append(cert.serial_no)

    return ordinary, panel


async def revoke_account_certificates(session: Session, account_ids: list[int], *,
                                      except_panel_users: bool = False) -> list[str]:
    """
    Returns the serial numbers. New certificates have to be made impossible before. Stops at the first error; may be
    repeated then.
    """
    for _ in range(20):
        # a certificate that Step CA is issuing at this moment has to be revoked too
        if not session.exec(select(TinyInvitation.id).where(
                TinyInvitation.account_id.in_(account_ids), TinyInvitation.status == InvitationStatus.LOCKED,
                TinyInvitation.expires_at > utc_now())).first():
            break
        session.rollback()
        await asyncio.sleep(0.5)

    ordinary, panel = split_by_panel_access(session, account_ids)
    serials = ordinary if except_panel_users else ordinary + panel

    for serial_no in serials:
        try:
            await common_revoke(session, serial_no, RevocationReason.affiliationChanged)
        except CertAlreadyRevokedError:
            pass
        except NoDefaultProvisioner:
            raise TinyPKIError(404, TinyPKIErrorReason.NO_DEFAULT_PROVISIONER)
        except RevokeReqStalledError:
            raise TinyPKIError(500, TinyPKIErrorReason.REVOKE_REQ_STALLED)
        except TinyPKIError:
            raise
        except (RuntimeError, httpx.HTTPError) as e:
            app_logger.exception("Unable to revoke an account's certificate", serial_no=serial_no, exc_info=e)
            raise TinyPKIError(502, TinyPKIErrorReason.REVOKE_GENERIC_ERR)

    return serials
