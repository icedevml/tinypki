from typing import Annotated, Optional

import psycopg2
from fastapi import APIRouter, Body, Depends, Path, Request
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select

from ..dbmodels.tinypki import AdminRole, IdentityProvider, TinyBlueprint, TinyJWKProvisioner, SubjectMode, KeygenFlow
from ..dependencies import get_session
from ..internal.access import is_operator, operator_access
from ..internal.admins import sign_in_provisioners
from ..internal.api_examples import errors, examples
from ..internal.exc import TinyPKIError, TinyPKIErrorReason
from ..internal.features import Feature, check_any_enabled, check_kind_enabled
from ..internal.gateway import check_not_in_groups
from ..internal.identity import ATTRIBUTES
from ..internal.key_spec import DEFAULT_KEY_ALGORITHM, SUPPORTED_KEY_SPECS_STR
from ..internal.self_service import SelfService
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
    grants_role: Optional[AdminRole] = Field(examples=[None])
    available_to_operators: bool = Field(examples=[True])
    self_service: Optional[SelfService] = Field()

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
    grants_role: Optional[AdminRole] = Field(
        default=None, description="Whoever is invited with this blueprint becomes a user of the panel with this role: the "
                                  "invitation's identity (its first DNS or e-mail SAN) can sign in. Needs a "
                                  "provisioner whose certificates are allowed to sign in. null: no access to the panel")
    available_to_operators: bool = Field(
        default=False, description="Operators can create invitations with it. Not with grants_role")
    self_service: Optional[SelfService] = Field(
        default=None, description="Who can get a certificate without an invitation. null: nobody. Not with grants_role")

    # a misspelled or outdated field must not silently turn into a default
    model_config = {"extra": "forbid"}

    @field_validator("key_algorithm")
    @classmethod
    def check_key_algorithm(cls, value: str) -> str:
        if value not in SUPPORTED_KEY_SPECS_STR:
            raise ValueError("unsupported key algorithm")

        return value

    @model_validator(mode="after")
    def check_alt_names(self):
        # not in SelfService itself: settings stored before version 4.1 may have only a CN, and have to stay readable
        if self.self_service and not self.self_service.subject_alt_names:
            raise ValueError("self_service needs at least one of subject_alt_names")

        return self

    @model_validator(mode="after")
    def check_panel_access(self):
        if self.grants_role and (self.available_to_operators or self.self_service):
            raise ValueError("a blueprint that gives access to the panel is only for invitations by administrators: "
                             "available_to_operators and self_service can't be set")

        return self


class BlueprintCreateRequest(BlueprintUpdateRequest):
    name: NonEmptyStr = Field(examples=["employees"])


_EXAMPLES = {
    "regular": ("Certificates for employees", {
        "provisioner_name": "tinypki", "not_before": "-1m", "not_after": "1y", "invitation_validity": "7d",
        "key_algorithm": DEFAULT_KEY_ALGORITHM, "keygen_flow": "CLIENT_SIDE", "subject_mode": "SIMPLE_EMAIL",
        "available_to_operators": True}),
    "github": ("Certificates for members of an organization on GitHub, without invitations", {
        "provisioner_name": "tinypki", "not_after": "30d", "self_service": {
            "provider": "GitHub", "common_name": "{username}", "subject_alt_names": ["email:{email}"],
            "conditions": [{"attribute": "groups", "operator": "ONE_OF", "values": ["example-org"]}],
            "max_certificates": 3}}),
    "servers": ("Short-lived server certificates", {
        "provisioner_name": "tinypki", "not_before": "-1m", "not_after": "90d", "invitation_validity": "12h",
        "key_algorithm": "RSASSA-PKCS1-v1_5/3072/SHA-256", "keygen_flow": "SERVER_SIDE", "subject_mode": "SIMPLE_DNS"}),
    "administrators": ("Administrators of TinyPKI", {
        "provisioner_name": "tinypki", "not_before": "-1m", "not_after": "1y", "invitation_validity": "24h",
        "key_algorithm": DEFAULT_KEY_ALGORITHM, "keygen_flow": "CLIENT_SIDE", "subject_mode": "DEFAULT",
        "grants_role": "ADMIN"}),
}
_NAMES = {"regular": "employees", "github": "github-members", "servers": "servers", "administrators": "admin"}
_UPDATE_EXAMPLES = examples(**_EXAMPLES)
_CREATE_EXAMPLES = examples(**{key: (summary, {"name": _NAMES[key], **value})
                               for key, (summary, value) in _EXAMPLES.items()})
_PROVISIONER_ERRORS = ((400, TinyPKIErrorReason.NO_SUCH_JWK_PROVISIONER), (400, TinyPKIErrorReason.PROVISIONER_WITHOUT_SIGN_IN),
                       (400, TinyPKIErrorReason.NO_SUCH_IDENTITY_PROVIDER), (403, TinyPKIErrorReason.FEATURE_DISABLED))

BlueprintName = Annotated[str, Path(examples=["employees"])]


class ListKeyAlgorithmsResponse(BaseModel):
    key_algorithms: list[str] = Field(examples=[list(dict.fromkeys(SUPPORTED_KEY_SPECS_STR))],
                                      description="The first one is the default")


def _get_blueprint(session: Session, name: str) -> TinyBlueprint:
    blueprint = session.get(TinyBlueprint, name)

    if not blueprint:
        raise TinyPKIError(404, TinyPKIErrorReason.OBJECT_NOT_FOUND)

    return blueprint


def _check_provisioner(session: Session, body: BlueprintUpdateRequest, current: Optional[TinyBlueprint] = None) -> None:
    if not session.get(TinyJWKProvisioner, body.provisioner_name):
        raise TinyPKIError(400, TinyPKIErrorReason.NO_SUCH_JWK_PROVISIONER)

    if body.grants_role and body.provisioner_name not in sign_in_provisioners(session):
        raise TinyPKIError(400, TinyPKIErrorReason.PROVISIONER_WITHOUT_SIGN_IN)

    if settings := body.self_service:
        provider = session.get(IdentityProvider, settings.provider)

        if not provider:
            raise TinyPKIError(400, TinyPKIErrorReason.NO_SUCH_IDENTITY_PROVIDER)

        # settings from before the feature or the provider's protocol was turned off may stay, so that the rest can be changed
        if not (current and current.self_service == settings.model_dump(mode="json")):
            check_any_enabled(Feature.SELF_SERVICE)
            check_kind_enabled(provider.kind)

        for condition in settings.conditions:
            if condition.attribute not in {*ATTRIBUTES, *provider.mapping}:
                raise TinyPKIError(400, TinyPKIErrorReason.INVALID_REQUEST,
                                   f"The identity provider's mapping has no attribute \"{condition.attribute}\".")


@router.get("/api/key-algorithms", summary="List supported key algorithms")
def route_api_list_key_algorithms() -> ListKeyAlgorithmsResponse:
    return ListKeyAlgorithmsResponse(key_algorithms=list(dict.fromkeys(SUPPORTED_KEY_SPECS_STR)))


@router.get("/api/blueprints", summary="List blueprints")
@operator_access
def route_api_list_blueprints(
        request: Request,
        session: Session = Depends(get_session)
) -> ListBlueprintsResponse:
    """Operators see only the ones that they can use."""
    query = select(TinyBlueprint).order_by(TinyBlueprint.name)

    if is_operator(request):
        query = query.where(TinyBlueprint.available_to_operators)

    blueprints = list(session.exec(query).all())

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
    validity and the role they grant in the panel don't change.
    """
    blueprint = _get_blueprint(session, name)
    _check_provisioner(session, body, blueprint)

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
    """Blueprints with invitations, or in rules of access groups, can't be deleted."""
    blueprint = _get_blueprint(session, name)
    check_not_in_groups(session, "blueprints", name)

    try:
        session.delete(blueprint)
        session.commit()
    except IntegrityError as e:
        if isinstance(e.orig, psycopg2.errors.IntegrityError):
            raise TinyPKIError(400, TinyPKIErrorReason.UNABLE_TO_DELETE_RESOURCE_HAS_DEPENDENCIES)
        raise
