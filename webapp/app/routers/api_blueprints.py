from typing import Annotated

import psycopg2
from fastapi import APIRouter, Body, Depends, Path
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select

from ..dbmodels.tinypki import TinyBlueprint, TinyJWKProvisioner, SubjectMode, KeygenFlow
from ..dependencies import get_session
from ..internal.admins import sign_in_provisioners
from ..internal.api_examples import errors, examples
from ..internal.exc import TinyPKIError, TinyPKIErrorReason
from ..internal.key_spec import DEFAULT_KEY_ALGORITHM, SUPPORTED_KEY_SPECS_STR
from ..internal.validators import Duration, GoDuration, NonEmptyStr

router = APIRouter()


class BlueprintOut(BaseModel):
    name: str = Field(examples=["employees"])
    provisioner_name: str = Field(examples=["tinypki"])
    not_before: str = Field(examples=["-1m"])
    not_after: str = Field(examples=["1y"])
    invitation_validity: str = Field(examples=["7d"])
    key_algorithm: str = Field(examples=[DEFAULT_KEY_ALGORITHM])
    keygen_flow: KeygenFlow = Field(examples=[KeygenFlow.CLIENT_SIDE])
    subject_mode: SubjectMode = Field(examples=[SubjectMode.SIMPLE_EMAIL])
    grants_admin: bool = Field(examples=[False])

    model_config = {"from_attributes": True}


class ListBlueprintsResponse(BaseModel):
    blueprints: list[BlueprintOut]


class BlueprintUpdateRequest(BaseModel):
    provisioner_name: str = Field(examples=["tinypki"], description="A provisioner registered in TinyPKI")
    not_before: GoDuration = Field(
        default="-1m", description="Offset of the certificate's \"not before\" time; negative to tolerate clock skew")
    not_after: Duration = Field(
        default="2y", description="Default validity of issued certificates: a number and a unit (m, h, d, or y for 365 "
                                  "days), e.g. 12h, 90d or 1y")
    invitation_validity: Duration = Field(
        default="7d", description="How long invitations can be redeemed, e.g. 30m, 24h or 7d")
    key_algorithm: str = Field(default=DEFAULT_KEY_ALGORITHM, description="One of /api/key-algorithms")
    keygen_flow: KeygenFlow = Field(default=KeygenFlow.CLIENT_SIDE)
    subject_mode: SubjectMode = Field(default=SubjectMode.SIMPLE_EMAIL)
    grants_admin: bool = Field(
        default=False, description="Whoever is invited with this blueprint becomes a TinyPKI administrator: the "
                                   "invitation's identity (its CN, or else the first DNS/e-mail SAN) can sign in to the "
                                   "panel. Needs a provisioner whose certificates are allowed to sign in")

    # a misspelled or outdated field must not silently turn into a default
    model_config = {"extra": "forbid"}

    @field_validator("key_algorithm")
    @classmethod
    def check_key_algorithm(cls, value: str) -> str:
        if value not in SUPPORTED_KEY_SPECS_STR:
            raise ValueError("unsupported key algorithm")

        return value


class BlueprintCreateRequest(BlueprintUpdateRequest):
    name: NonEmptyStr = Field(examples=["employees"])


_EXAMPLES = {
    "regular": ("Certificates for employees", {
        "provisioner_name": "tinypki", "not_before": "-1m", "not_after": "1y", "invitation_validity": "7d",
        "key_algorithm": DEFAULT_KEY_ALGORITHM, "keygen_flow": "CLIENT_SIDE", "subject_mode": "SIMPLE_EMAIL",
        "grants_admin": False}),
    "servers": ("Short-lived server certificates", {
        "provisioner_name": "tinypki", "not_before": "-1m", "not_after": "90d", "invitation_validity": "12h",
        "key_algorithm": "RSASSA-PKCS1-v1_5/3072/SHA-256", "keygen_flow": "SERVER_SIDE", "subject_mode": "SIMPLE_DNS",
        "grants_admin": False}),
    "administrators": ("Administrators of TinyPKI", {
        "provisioner_name": "tinypki", "not_before": "-1m", "not_after": "1y", "invitation_validity": "24h",
        "key_algorithm": DEFAULT_KEY_ALGORITHM, "keygen_flow": "CLIENT_SIDE", "subject_mode": "DEFAULT",
        "grants_admin": True}),
}
_NAMES = {"regular": "employees", "servers": "servers", "administrators": "admin"}
_UPDATE_EXAMPLES = examples(**_EXAMPLES)
_CREATE_EXAMPLES = examples(**{key: (summary, {"name": _NAMES[key], **value})
                               for key, (summary, value) in _EXAMPLES.items()})
_PROVISIONER_ERRORS = ((400, TinyPKIErrorReason.NO_SUCH_JWK_PROVISIONER), (400, TinyPKIErrorReason.PROVISIONER_WITHOUT_SIGN_IN))

BlueprintName = Annotated[str, Path(examples=["employees"])]


class ListKeyAlgorithmsResponse(BaseModel):
    key_algorithms: list[str] = Field(examples=[list(dict.fromkeys(SUPPORTED_KEY_SPECS_STR))],
                                      description="The first one is the default")


def _get_blueprint(session: Session, name: str) -> TinyBlueprint:
    blueprint = session.get(TinyBlueprint, name)

    if not blueprint:
        raise TinyPKIError(404, TinyPKIErrorReason.OBJECT_NOT_FOUND)

    return blueprint


def _check_provisioner(session: Session, body: BlueprintUpdateRequest) -> None:
    if not session.get(TinyJWKProvisioner, body.provisioner_name):
        raise TinyPKIError(400, TinyPKIErrorReason.NO_SUCH_JWK_PROVISIONER)

    if body.grants_admin and body.provisioner_name not in sign_in_provisioners(session):
        raise TinyPKIError(400, TinyPKIErrorReason.PROVISIONER_WITHOUT_SIGN_IN)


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


@router.post("/api/blueprints", status_code=201, summary="Create a blueprint",
             responses=errors(*_PROVISIONER_ERRORS, (409, TinyPKIErrorReason.BLUEPRINT_ALREADY_EXISTS)))
def route_api_create_blueprint(
        body: Annotated[BlueprintCreateRequest, Body(openapi_examples=_CREATE_EXAMPLES)],
        session: Session = Depends(get_session)
) -> BlueprintOut:
    _check_provisioner(session, body)

    if session.get(TinyBlueprint, body.name):
        raise TinyPKIError(409, TinyPKIErrorReason.BLUEPRINT_ALREADY_EXISTS)

    blueprint = TinyBlueprint(**body.model_dump())
    session.add(blueprint)
    session.commit()
    session.refresh(blueprint)
    return blueprint


@router.put("/api/blueprints/{name:path}", summary="Update a blueprint",
            responses=errors(*_PROVISIONER_ERRORS, (404, TinyPKIErrorReason.OBJECT_NOT_FOUND)))
def route_api_update_blueprint(
        name: BlueprintName,
        body: Annotated[BlueprintUpdateRequest, Body(openapi_examples=_UPDATE_EXAMPLES)],
        session: Session = Depends(get_session)
) -> BlueprintOut:
    """
    Pending invitations use the updated key and "not before" settings; their expiration, certificate
    validity and whether they grant access to the panel don't change.
    """
    blueprint = _get_blueprint(session, name)
    _check_provisioner(session, body)

    for key, value in body.model_dump().items():
        setattr(blueprint, key, value)

    session.add(blueprint)
    session.commit()
    session.refresh(blueprint)
    return blueprint


@router.delete("/api/blueprints/{name:path}", status_code=204, summary="Delete a blueprint",
               responses=errors((400, TinyPKIErrorReason.UNABLE_TO_DELETE_RESOURCE_HAS_DEPENDENCIES),
                                (404, TinyPKIErrorReason.OBJECT_NOT_FOUND)))
def route_api_delete_blueprint(name: BlueprintName, session: Session = Depends(get_session)):
    """Blueprints with invitations can't be deleted."""
    blueprint = _get_blueprint(session, name)

    try:
        session.delete(blueprint)
        session.commit()
    except IntegrityError as e:
        if isinstance(e.orig, psycopg2.errors.IntegrityError):
            raise TinyPKIError(400, TinyPKIErrorReason.UNABLE_TO_DELETE_RESOURCE_HAS_DEPENDENCIES)
        raise
