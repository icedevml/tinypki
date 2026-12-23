from datetime import datetime, timezone
from typing import Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlmodel import Session

from ..dependencies import get_session
from ..internal.admins import list_admins, remove_admin, admin_certificates

router = APIRouter()


class AdminOut(BaseModel):
    identity: str = Field(examples=["tinyadmin"])
    created_at: datetime
    created_by: Optional[str] = Field(examples=[None], description="Administrator who created the invitation; "
                                                                   "null for the one created by bootstrap")
    valid_certificates: list[str] = Field(description="Serial numbers of the administrator's unexpired, "
                                                      "unrevoked certificates")


class ListAdminsResponse(BaseModel):
    admins: list[AdminOut]


@router.get("/api/admins", summary="List TinyPKI administrators")
def route_api_list_admins(session: Session = Depends(get_session)) -> ListAdminsResponse:
    """New administrators are added with invitations created with `grants_admin: true`."""
    now = datetime.now(timezone.utc).replace(tzinfo=None)

    return ListAdminsResponse(admins=[
        AdminOut(
            identity=a.identity,
            created_at=a.created_at,
            created_by=a.created_by,
            valid_certificates=[c.serial_no for c in admin_certificates(session, a.identity, now)],
        )
        for a in list_admins(session)
    ])


@router.delete("/api/admins/{identity:path}", status_code=204, summary="Remove a TinyPKI administrator")
def route_api_remove_admin(identity: str, session: Session = Depends(get_session)):
    """
    Their certificates stop working for TinyPKI immediately, without being revoked.
    The last administrator can't be removed.
    """
    remove_admin(session, identity)
