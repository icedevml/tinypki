from datetime import datetime, timezone
from typing import Annotated

import psycopg2
from fastapi import APIRouter, Depends, HTTPException, Path, Request
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select

from ..config import TINYPKI_MANAGED_PROVISIONER
from ..dbmodels.tinypki import TinyJWKProvisioner
from ..dependencies import get_session
from ..internal.admins import check_not_last_sign_in_provisioner, set_sign_in
from ..internal.api_examples import errors
from ..internal.exc import ProvisionerNotFound, TinyPKIError, TinyPKIErrorReason
from ..internal.gateway import forget_decisions
from ..internal.provisioner_store import save_provisioner
from ..internal.validators import NonEmptyStr
from ..middleware import app_logger
from ..stepapi.provisioner import get_provisioner_jwk

router = APIRouter()


class ProvisionerOut(BaseModel):
    name: str = Field(examples=["tinypki"])
    is_default: bool = Field(examples=[True], description="Certificates are revoked through it")
    allows_sign_in: bool = Field(examples=[True], description="Administrators can sign in to TinyPKI with certificates issued through it")
    registered_at: datetime = Field(examples=["2026-01-05T09:12:43.917264"])

    model_config = {"from_attributes": True}


class ListProvisionersResponse(BaseModel):
    provisioners: list[ProvisionerOut]


class ProvisionerCreateRequest(BaseModel):
    name: NonEmptyStr = Field(examples=["office"], description="Name of an existing JWK provisioner in Step CA")
    password: str = Field(min_length=1, examples=["the-provisioner-password"], description="Password of the provisioner's encrypted key")
    make_default: bool = Field(default=False, description="The first registered provisioner is always the default one")


@router.get("/api/provisioners", summary="List registered JWK provisioners")
def route_api_list_provisioners(session: Session = Depends(get_session)) -> ListProvisionersResponse:
    return ListProvisionersResponse(provisioners=list(session.exec(
        select(TinyJWKProvisioner).order_by(TinyJWKProvisioner.name)
    ).all()))


@router.post("/api/provisioners", status_code=201, summary="Register a JWK provisioner", responses=errors(
    (400, TinyPKIErrorReason.PROVISIONER_FAILED_LOGIN),
    (400, TinyPKIErrorReason.UNSUPPORTED_PROVISIONER_KEY),
    (409, TinyPKIErrorReason.PROVISIONER_ALREADY_EXISTS),
))
async def route_api_create_provisioner(
        body: ProvisionerCreateRequest,
        session: Session = Depends(get_session)
) -> ProvisionerOut:
    """
    The provisioner's private key is fetched from Step CA, decrypted, and stored encrypted with TinyPKI's own key.
    Certificates issued through it can't sign in to TinyPKI, unless that is allowed separately.
    """
    try:
        provisioner = await get_provisioner_jwk(body.name, password=body.password)
    except (ProvisionerNotFound, HTTPException, KeyError):
        # no such provisioner, wrong password, or Step CA doesn't publish its encrypted key
        raise TinyPKIError(400, TinyPKIErrorReason.PROVISIONER_FAILED_LOGIN)

    try:
        save_provisioner(session, provisioner, make_default=body.make_default)
    except IntegrityError:
        raise TinyPKIError(409, TinyPKIErrorReason.PROVISIONER_ALREADY_EXISTS)

    return session.get_one(TinyJWKProvisioner, body.name)


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


_NAME = Path(examples=["office"])


class SignInRequest(BaseModel):
    allowed: bool = Field(examples=[True])


@router.put("/api/provisioners/{name:path}/sign-in", status_code=204,
            summary="Allow or forbid signing in with a provisioner's certificates", responses=errors(
                (404, TinyPKIErrorReason.OBJECT_NOT_FOUND),
                (409, TinyPKIErrorReason.ADMIN_NAME_HAS_CERTIFICATES),
                (409, TinyPKIErrorReason.LAST_SIGN_IN_PROVISIONER),
            ))
def route_api_set_sign_in(name: Annotated[str, _NAME], body: SignInRequest, request: Request,
                          session: Session = Depends(get_session)):
    """
    Anyone who has the provisioner's password can issue a certificate with an administrator's name through it, with
    Step CLI, and sign in to TinyPKI when this is allowed. Refused while valid certificates with names of administrators
    exist that would start to work, and if no administrator could sign in afterwards.
    """
    provisioner = session.get(TinyJWKProvisioner, name)

    if not provisioner:
        raise TinyPKIError(404, TinyPKIErrorReason.OBJECT_NOT_FOUND)

    set_sign_in(session, provisioner, body.allowed, _now())
    forget_decisions()
    app_logger.info("Signing in with a provisioner's certificates changed", name=name, allowed=body.allowed,
                    by=request.state.auth_client_cert["identity"])


@router.delete("/api/provisioners/{name:path}", status_code=204, summary="Remove a registered JWK provisioner",
               responses=errors(
                   (400, TinyPKIErrorReason.UNABLE_TO_DELETE_RESOURCE_HAS_DEPENDENCIES),
                   (404, TinyPKIErrorReason.OBJECT_NOT_FOUND),
                   (409, TinyPKIErrorReason.LAST_SIGN_IN_PROVISIONER),
               ))
def route_api_delete_provisioner(name: Annotated[str, _NAME], session: Session = Depends(get_session)):
    """
    Removes TinyPKI's copy of the key only; the provisioner itself stays in Step CA. If it was the default one,
    another registered provisioner becomes the default (TinyPKI's own, or else the one registered first), because
    certificates are revoked through the default provisioner. Refused if no administrator could sign in afterwards.
    """
    provisioner = session.get(TinyJWKProvisioner, name)

    if not provisioner:
        raise TinyPKIError(404, TinyPKIErrorReason.OBJECT_NOT_FOUND)

    if provisioner.allows_sign_in:
        check_not_last_sign_in_provisioner(session, name, _now())

    try:
        session.delete(provisioner)
        session.flush()

        if provisioner.is_default:
            others = session.exec(select(TinyJWKProvisioner).order_by(TinyJWKProvisioner.registered_at)).all()
            successor = next((p for p in others if p.name == TINYPKI_MANAGED_PROVISIONER), others[0] if others else None)

            if successor:
                successor.is_default = True
                session.add(successor)

        session.commit()
    except IntegrityError as e:
        session.rollback()

        if isinstance(e.orig, psycopg2.errors.IntegrityError):
            raise TinyPKIError(400, TinyPKIErrorReason.UNABLE_TO_DELETE_RESOURCE_HAS_DEPENDENCIES)
        raise
