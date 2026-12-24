from datetime import datetime, timezone
from typing import Annotated, Optional

import httpx
from fastapi import APIRouter, Depends, Path, Request
from pydantic import BaseModel, Field
from sqlmodel import Session

from ..dependencies import get_session
from ..internal.admins import (list_admins, remove_admin, admin_certificates, certificates_by_identity,
                               get_removable_admin)
from ..internal.api_examples import errors
from ..internal.exc import NoDefaultProvisioner, RevokeReqStalledError, TinyPKIError, TinyPKIErrorReason
from ..internal.invitation_logic import cancel_admin_invitations
from ..internal.x509_revoke import common_revoke
from ..middleware import app_logger
from ..stepapi.revoke import CertAlreadyRevokedError, RevocationReason

router = APIRouter()


class AdminOut(BaseModel):
    identity: str = Field(examples=["tinyadmin"])
    created_at: datetime = Field(examples=["2026-01-05T09:12:44.302118"])
    created_by: Optional[str] = Field(examples=[None], description="Administrator who created the invitation; "
                                                                   "null for the one created by bootstrap")
    valid_certificates: list[str] = Field(examples=[["209605517770359823154247719758652479602"]],
                                         description="Serial numbers of the administrator's unexpired, "
                                                      "unrevoked certificates")


class ListAdminsResponse(BaseModel):
    admins: list[AdminOut]


@router.get("/api/admins", summary="List TinyPKI administrators")
def route_api_list_admins(session: Session = Depends(get_session)) -> ListAdminsResponse:
    """New administrators are added with invitations whose blueprint has `grants_admin: true`."""
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    admins = list_admins(session)
    certificates = certificates_by_identity(session, [a.identity for a in admins], now)

    return ListAdminsResponse(admins=[
        AdminOut(
            identity=a.identity,
            created_at=a.created_at,
            created_by=a.created_by,
            valid_certificates=[c.serial_no for c in certificates[a.identity]],
        )
        for a in admins
    ])


@router.delete("/api/admins/{identity:path}", status_code=204, summary="Remove a TinyPKI administrator",
               responses=errors(
                   (400, TinyPKIErrorReason.LAST_ADMIN),
                   (404, TinyPKIErrorReason.OBJECT_NOT_FOUND),
                   (404, TinyPKIErrorReason.NO_DEFAULT_PROVISIONER),
                   (500, TinyPKIErrorReason.REVOKE_REQ_STALLED),
                   (502, TinyPKIErrorReason.REVOKE_GENERIC_ERR),
               ))
async def route_api_remove_admin(identity: Annotated[str, Path(examples=["anna-admin"])],
                                 request: Request, session: Session = Depends(get_session)):
    """
    Their valid certificates are revoked (reason: privilegeWithdrawn), so that they can't come back to life if the
    same name is invited again. Administrator invitations with their name that haven't been redeemed are deleted for the
    same reason. The last administrator with a valid certificate can't be removed.
    """
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    admin = get_removable_admin(session, identity, now)
    # first, so that no certificate is issued after the existing ones have been looked up
    cancelled = cancel_admin_invitations(session, admin.identity, now)
    serials = [c.serial_no for c in admin_certificates(session, admin.identity, now)]

    # before the removal: if a certificate can't be revoked, the administrator stays and it can be tried again
    for serial_no in serials:
        try:
            await common_revoke(session, serial_no, RevocationReason.privilegeWithdrawn)
        except CertAlreadyRevokedError:
            pass
        except NoDefaultProvisioner:
            raise TinyPKIError(404, TinyPKIErrorReason.NO_DEFAULT_PROVISIONER)
        except RevokeReqStalledError:
            raise TinyPKIError(500, TinyPKIErrorReason.REVOKE_REQ_STALLED)
        except TinyPKIError:
            raise
        except (RuntimeError, httpx.HTTPError) as e:
            app_logger.exception("Unable to revoke an administrator's certificate", serial_no=serial_no, exc_info=e)
            raise TinyPKIError(502, TinyPKIErrorReason.REVOKE_GENERIC_ERR)

    remove_admin(session, admin.identity, now)
    app_logger.info("Administrator removed", identity=admin.identity, revoked_certificates=serials,
                    deleted_invitations=cancelled,
                    by=request.state.auth_client_cert["identity"])
