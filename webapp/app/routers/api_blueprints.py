import psycopg2
from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select

from ..dbmodels.tinypki import TinyBlueprint, TinyJWKProvisioner, SubjectMode, KeygenFlow
from ..dependencies import get_session
from ..internal.exc import TinyPKIError, TinyPKIErrorReason
from ..internal.key_spec import SUPPORTED_KEY_SPECS_STR
from ..internal.validators import GoDuration, NonEmptyStr

router = APIRouter()


class BlueprintOut(BaseModel):
    name: str = Field(...)
    provisioner_name: str
    not_before: str
    not_after_days: int
    invitation_validity_days: int
    key_algorithm: str
    keygen_flow: KeygenFlow
    subject_mode: SubjectMode

    model_config = {"from_attributes": True}


class ListBlueprintsResponse(BaseModel):
    blueprints: list[BlueprintOut]


class BlueprintUpdateRequest(BaseModel):
    provisioner_name: str = Field(examples=["tinypki"], description="A provisioner registered in TinyPKI")
    not_before: GoDuration = Field(
        default="-1m", description="Offset of the certificate's \"not before\" time; negative to tolerate clock skew")
    not_after_days: int = Field(default=730, ge=1, description="Default validity of issued certificates")
    invitation_validity_days: int = Field(default=7, ge=1, description="How long invitations can be redeemed")
    key_algorithm: str = Field(examples=["ECDSA/P-256/SHA-256"], description="One of /api/key-algorithms")
    keygen_flow: KeygenFlow = Field(default=KeygenFlow.CLIENT_SIDE)
    subject_mode: SubjectMode = Field(default=SubjectMode.SIMPLE_EMAIL)

    @field_validator("key_algorithm")
    @classmethod
    def check_key_algorithm(cls, value: str) -> str:
        if value not in SUPPORTED_KEY_SPECS_STR:
            raise ValueError("unsupported key algorithm")

        return value


class BlueprintCreateRequest(BlueprintUpdateRequest):
    name: NonEmptyStr


class ListKeyAlgorithmsResponse(BaseModel):
    key_algorithms: list[str] = Field(examples=[["ECDSA/P-256/SHA-256"]])


def _get_blueprint(session: Session, name: str) -> TinyBlueprint:
    blueprint = session.get(TinyBlueprint, name)

    if not blueprint:
        raise TinyPKIError(404, TinyPKIErrorReason.OBJECT_NOT_FOUND)

    return blueprint


def _check_provisioner(session: Session, name: str) -> None:
    if not session.get(TinyJWKProvisioner, name):
        raise TinyPKIError(400, TinyPKIErrorReason.NO_SUCH_JWK_PROVISIONER)


@router.get("/api/key-algorithms", summary="List supported key algorithms")
def route_api_list_key_algorithms() -> ListKeyAlgorithmsResponse:
    return ListKeyAlgorithmsResponse(key_algorithms=list(dict.fromkeys(SUPPORTED_KEY_SPECS_STR)))


@router.get("/api/blueprints", summary="List blueprints")
def route_api_list_blueprints(
        session: Session = Depends(get_session)
) -> ListBlueprintsResponse:
    blueprints = list(session.exec(
        select(TinyBlueprint).order_by(TinyBlueprint.name)
    ).all())

    return ListBlueprintsResponse(
        blueprints=blueprints
    )


@router.post("/api/blueprints", status_code=201, summary="Create a blueprint")
def route_api_create_blueprint(
        body: BlueprintCreateRequest,
        session: Session = Depends(get_session)
) -> BlueprintOut:
    _check_provisioner(session, body.provisioner_name)

    if session.get(TinyBlueprint, body.name):
        raise TinyPKIError(409, TinyPKIErrorReason.BLUEPRINT_ALREADY_EXISTS)

    blueprint = TinyBlueprint(**body.model_dump())
    session.add(blueprint)
    session.commit()
    session.refresh(blueprint)
    return blueprint


@router.put("/api/blueprints/{name:path}", summary="Update a blueprint")
def route_api_update_blueprint(
        name: str,
        body: BlueprintUpdateRequest,
        session: Session = Depends(get_session)
) -> BlueprintOut:
    """
    Pending invitations use the updated key and "not before" settings; their expiration and certificate validity
    don't change.
    """
    blueprint = _get_blueprint(session, name)
    _check_provisioner(session, body.provisioner_name)

    for key, value in body.model_dump().items():
        setattr(blueprint, key, value)

    session.add(blueprint)
    session.commit()
    session.refresh(blueprint)
    return blueprint


@router.delete("/api/blueprints/{name:path}", status_code=204, summary="Delete a blueprint")
def route_api_delete_blueprint(name: str, session: Session = Depends(get_session)):
    """Blueprints with invitations can't be deleted."""
    blueprint = _get_blueprint(session, name)

    try:
        session.delete(blueprint)
        session.commit()
    except IntegrityError as e:
        if isinstance(e.orig, psycopg2.errors.IntegrityError):
            raise TinyPKIError(400, TinyPKIErrorReason.UNABLE_TO_DELETE_RESOURCE_HAS_DEPENDENCIES)
        raise
