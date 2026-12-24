import asyncio
from datetime import datetime
from typing import Annotated, Optional

import httpx
from fastapi import APIRouter, Depends, Path, Query, Request
from pydantic import BaseModel, Field
from sqlmodel import Session, func, or_, select

from ..dbmodels.tinypki import Account, InvitationStatus, TinyInvitation
from ..dependencies import get_session
from ..internal.access import is_operator, operator_access
from ..internal.admins import is_panel_certificate
from ..internal.api_examples import ISSUED_AT, SERIAL_NO, errors
from ..internal.enrollment import utc_now
from ..internal.exc import NoDefaultProvisioner, RevokeReqStalledError, TinyPKIError, TinyPKIErrorReason
from ..internal.self_service import account_certificates, cancel_pending
from ..internal.x509_revoke import common_revoke
from ..middleware import app_logger
from ..stepapi.revoke import CertAlreadyRevokedError, RevocationReason

router = APIRouter()

ACCOUNTS_PER_PAGE = 100


class AccountOut(BaseModel):
    id: int = Field(examples=[7])
    provider_name: str = Field(examples=["GitHub"])
    subject: str = Field(examples=["583231"], description="The provider's id of the user, which never changes")
    username: Optional[str] = Field(examples=["janusz"])
    name: Optional[str] = Field(examples=["Janusz Kowalski"])
    email: Optional[str] = Field(examples=["janusz@example.com"])
    blocked: bool = Field(examples=[False])
    created_at: datetime = Field(examples=[ISSUED_AT])
    last_sign_in_at: datetime = Field(examples=[ISSUED_AT])
    valid_certificates: list[str] = Field(examples=[[SERIAL_NO]], description="Serial numbers of the unexpired, unrevoked "
                                                                              "certificates that the account obtained")


class ListAccountsResponse(BaseModel):
    count: int = Field(examples=[1], description="All that match, not only the ones on this page")
    accounts: list[AccountOut]


@router.get("/api/accounts", summary="List accounts that got certificates by signing in with an identity provider")
@operator_access
def route_api_list_accounts(
        search: Annotated[Optional[str], Query(description="Part of the username, name or e-mail address")] = None,
        page_no: Annotated[int, Query(ge=1, description="100 accounts per page")] = 1,
        session: Session = Depends(get_session)) -> ListAccountsResponse:
    """The ones that signed in last come first. The names and addresses are from that sign-in."""
    query = select(Account)

    if search and search.strip():
        query = query.where(or_(*(column.icontains(search.strip(), autoescape=True)
                                  for column in (Account.username, Account.name, Account.email))))

    count = session.exec(select(func.count()).select_from(query.subquery())).one()
    accounts = session.exec(query.order_by(Account.last_sign_in_at.desc(), Account.id)
                            .offset((page_no - 1) * ACCOUNTS_PER_PAGE).limit(ACCOUNTS_PER_PAGE)).all()
    certificates = account_certificates(session, [a.id for a in accounts], utc_now())

    return ListAccountsResponse(count=count, accounts=[
        AccountOut(**a.model_dump(), valid_certificates=[c.serial_no for c in certificates[a.id]]) for a in accounts])


def _get_account(session: Session, account_id: int) -> Account:
    account = session.get(Account, account_id)

    if not account:
        raise TinyPKIError(404, TinyPKIErrorReason.OBJECT_NOT_FOUND)

    return account


AccountId = Annotated[int, Path(examples=[7])]


@router.post("/api/accounts/{account_id}/block", status_code=204, summary="Block an account and revoke its certificates",
             responses=errors(
                 (403, TinyPKIErrorReason.PANEL_USER_PROTECTED),
                 (404, TinyPKIErrorReason.OBJECT_NOT_FOUND),
                 (404, TinyPKIErrorReason.NO_DEFAULT_PROVISIONER),
                 (500, TinyPKIErrorReason.REVOKE_REQ_STALLED),
                 (502, TinyPKIErrorReason.REVOKE_GENERIC_ERR)))
@operator_access
async def route_api_block_account(account_id: AccountId, request: Request, session: Session = Depends(get_session)):
    """
    For people who have left: deleting their account at the identity provider doesn't affect certificates that exist. The
    account can't get new ones, and all of its valid certificates are revoked (reason: affiliationChanged). If that fails, it
    stays blocked and the request can be repeated. Operators can't block accounts that have certificates of panel users.
    """
    account = _get_account(session, account_id)
    certificates = account_certificates(session, [account_id], utc_now())[account_id]

    if is_operator(request) and any(is_panel_certificate(session, c) for c in certificates):
        raise TinyPKIError(403, TinyPKIErrorReason.PANEL_USER_PROTECTED)

    # first, so that no certificate is issued after the existing ones have been looked up
    account.blocked = True
    session.add(account)
    session.commit()
    cancel_pending(session, account_id)

    for _ in range(20):
        # a certificate that Step CA is issuing at this moment has to be revoked too
        if not session.exec(select(TinyInvitation.id).where(
                TinyInvitation.account_id == account_id, TinyInvitation.status == InvitationStatus.LOCKED,
                TinyInvitation.expires_at > utc_now())).first():
            break
        session.rollback()
        await asyncio.sleep(0.5)

    serials = [c.serial_no for c in account_certificates(session, [account_id], utc_now())[account_id]]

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

    app_logger.info("Account blocked", account_id=account_id, revoked_certificates=serials,
                    by=request.state.auth_client_cert["identity"])


@router.post("/api/accounts/{account_id}/unblock", status_code=204, summary="Let an account get certificates again",
             responses=errors((404, TinyPKIErrorReason.OBJECT_NOT_FOUND)))
@operator_access
def route_api_unblock_account(account_id: AccountId, request: Request, session: Session = Depends(get_session)):
    """Certificates that were revoked stay revoked."""
    account = _get_account(session, account_id)
    account.blocked = False
    session.add(account)
    session.commit()
    app_logger.info("Account unblocked", account_id=account_id, by=request.state.auth_client_cert["identity"])
