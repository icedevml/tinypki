from datetime import datetime

import psycopg2
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select

from ..config import TINYPKI_MANAGED_PROVISIONER
from ..dbmodels.tinypki import TinyJWKProvisioner
from ..dependencies import get_session
from ..internal.exc import ProvisionerNotFound, TinyPKIError, TinyPKIErrorReason
from ..internal.provisioner_store import save_provisioner
from ..internal.validators import NonEmptyStr
from ..stepapi.provisioner import get_provisioner_jwk

router = APIRouter()


class ProvisionerOut(BaseModel):
    name: str = Field(examples=["tinypki"])
    is_default: bool
    registered_at: datetime

    model_config = {"from_attributes": True}


class ListProvisionersResponse(BaseModel):
    provisioners: list[ProvisionerOut]


class ProvisionerCreateRequest(BaseModel):
    name: NonEmptyStr = Field(description="Name of an existing JWK provisioner in Step CA")
    password: str = Field(min_length=1, description="Password of the provisioner's encrypted key")
    make_default: bool = Field(default=False, description="The first registered provisioner is always the default one")


@router.get("/api/provisioners", summary="List registered JWK provisioners")
def route_api_list_provisioners(session: Session = Depends(get_session)) -> ListProvisionersResponse:
    return ListProvisionersResponse(provisioners=list(session.exec(
        select(TinyJWKProvisioner).order_by(TinyJWKProvisioner.name)
    ).all()))


@router.post("/api/provisioners", status_code=201, summary="Register a JWK provisioner")
async def route_api_create_provisioner(
        body: ProvisionerCreateRequest,
        session: Session = Depends(get_session)
) -> ProvisionerOut:
    """The provisioner's private key is fetched from Step CA, decrypted, and stored encrypted with TinyPKI's own key."""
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


@router.delete("/api/provisioners/{name:path}", status_code=204, summary="Remove a registered JWK provisioner")
def route_api_delete_provisioner(name: str, session: Session = Depends(get_session)):
    """
    Removes TinyPKI's copy of the key only; the provisioner itself stays in Step CA. If it was the default one,
    another registered provisioner becomes the default (TinyPKI's own, or else the one registered first), because
    certificates are revoked through the default provisioner.
    """
    provisioner = session.get(TinyJWKProvisioner, name)

    if not provisioner:
        raise TinyPKIError(404, TinyPKIErrorReason.OBJECT_NOT_FOUND)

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
