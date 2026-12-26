from contextlib import suppress
from typing import Annotated, Optional

import jmespath
from fastapi import APIRouter, Body, Depends, Path, Query, Request, Response
from pydantic import BaseModel, Field, field_validator, model_validator
from sqlmodel import Session, select

from ..dbmodels.tinypki import Account, EnrollmentKind, IdentityProvider, InvitationStatus, ProviderKind, TinyInvitation
from ..dependencies import get_session
from ..internal.account_revocation import REVOCATION_ERRORS, revoke_account_certificates, split_by_panel_access
from ..internal.api_examples import errors, examples
from ..internal.enrollment import (begin_sign_in, find_enrollment, finish_sign_in, get_enrollment, self_service_blueprints,
                                   start_enrollment, utc_now)
from ..internal.exc import TinyPKIError, TinyPKIErrorReason
from ..internal.features import SIGN_IN, check_enrollment_enabled, check_kind_enabled, needs_any
from ..internal.identity import ATTRIBUTE_NAME, Profile, encrypt_client_secret, redirect_uri
from ..internal.gateway import check_not_in_groups, forget_decisions
from ..internal.invitation_logic import delete_invitation
from ..internal.self_service import cancel_pending
from ..internal.validators import NonEmptyStr
from ..middleware import app_logger

router = APIRouter()

# for everything that isn't of use without identity providers; the rest is for looking at the existing ones and deleting them
_NEEDS_SIGN_IN = [Depends(needs_any(*SIGN_IN))]
_DISABLED = (403, TinyPKIErrorReason.FEATURE_DISABLED)

_GITHUB_DATA = {"user": "https://api.github.com/user", "emails": "https://api.github.com/user/emails",
                "orgs": "https://api.github.com/user/orgs"}
_GITHUB_MAPPING = {"id": "user.id", "username": "user.login", "name": "user.name", "email": "emails[?primary].email | [0]",
                   "email_verified": "emails[?primary].verified | [0]", "groups": "orgs[].login"}
_OIDC_MAPPING = {"username": "preferred_username", "name": "name", "email": "email", "email_verified": "email_verified",
                 "groups": "groups"}


class ProviderSettings(BaseModel):
    kind: ProviderKind = Field(examples=[ProviderKind.OAUTH2])
    client_id: NonEmptyStr = Field(examples=["Iv23liAbCdEfGh123456"])
    scopes: str = Field(examples=["user:email read:org"], description="Separated by spaces")
    issuer: Optional[NonEmptyStr] = Field(
        default=None, examples=[None], description="OIDC: the issuer exactly as the provider writes it, e.g. "
                                                   "https://accounts.google.com. Endpoints are read from it")
    authorization_url: Optional[NonEmptyStr] = Field(default=None, examples=["https://github.com/login/oauth/authorize"],
                                                     description="OAUTH2")
    token_url: Optional[NonEmptyStr] = Field(default=None, examples=["https://github.com/login/oauth/access_token"],
                                             description="OAUTH2")
    data_urls: dict[str, str] = Field(
        default={}, examples=[_GITHUB_DATA], description="OAUTH2: where the user's data are read from. The mapping refers "
                                                         "to the responses by these names")
    mapping: dict[str, NonEmptyStr] = Field(
        examples=[_GITHUB_MAPPING],
        description="JMESPath expressions that find the user's id, username, name, email, email_verified and groups in the "
                    "provider's data, and any other attributes to be used in conditions. OIDC: the data are the claims, "
                    "and the id is always \"sub\". OAUTH2: id is required, and must never change or pass to another user")


class ProviderOut(ProviderSettings):
    name: str = Field(examples=["GitHub"])

    model_config = {"from_attributes": True}


class ProviderUpdateRequest(ProviderSettings):
    client_secret: Optional[NonEmptyStr] = Field(default=None, examples=["0123456789abcdef0123456789abcdef01234567"],
                                                 description="null: keep the current one")

    model_config = {"extra": "forbid"}

    @field_validator("mapping")
    @classmethod
    def check_mapping(cls, value: dict[str, str]) -> dict[str, str]:
        for attribute, expression in value.items():
            if not ATTRIBUTE_NAME.fullmatch(attribute):
                raise ValueError(f"\"{attribute}\": names of attributes consist of a-z, 0-9 and _")

            try:
                jmespath.compile(expression)
            except jmespath.exceptions.JMESPathError as e:
                raise ValueError(f"the expression for \"{attribute}\" is wrong: {e}")

        return value

    @model_validator(mode="after")
    def check_kind(self):
        if self.kind is ProviderKind.OIDC:
            if not self.issuer or self.authorization_url or self.token_url or self.data_urls:
                raise ValueError("OIDC needs an issuer and no other addresses")
            if "id" in self.mapping:
                raise ValueError("OIDC identifies users by the claim \"sub\"; \"id\" can't be mapped")
            if "openid" not in self.scopes.split():
                raise ValueError("OIDC needs the scope \"openid\"")
        else:
            if self.issuer or not self.authorization_url or not self.token_url or not self.data_urls:
                raise ValueError("OAUTH2 needs authorization_url, token_url and data_urls, and no issuer")
            if "id" not in self.mapping:
                raise ValueError("the mapping needs an expression for \"id\"")

        for url in filter(None, [self.issuer, self.authorization_url, self.token_url, *self.data_urls.values()]):
            if not url.startswith("https://"):
                raise ValueError(f"{url}: addresses of identity providers must start with https://")

        return self


class ProviderCreateRequest(ProviderUpdateRequest):
    name: NonEmptyStr = Field(examples=["GitHub"], description="Collaborators see it on the button for signing in")
    client_secret: NonEmptyStr = Field(examples=["0123456789abcdef0123456789abcdef01234567"])


class ListProvidersResponse(BaseModel):
    redirect_uri: str = Field(examples=["https://pki.example.com/public/api/redeem/callback"],
                              description="To be registered at the providers")
    providers: list[ProviderOut]


_EXAMPLES = {
    "github": ("GitHub (OAuth 2.0)", {
        "kind": "OAUTH2", "client_id": "Iv23liAbCdEfGh123456", "client_secret": "0123456789abcdef0123456789abcdef01234567",
        "scopes": "user:email read:org", "authorization_url": "https://github.com/login/oauth/authorize",
        "token_url": "https://github.com/login/oauth/access_token", "data_urls": _GITHUB_DATA, "mapping": _GITHUB_MAPPING}),
    "keycloak": ("Keycloak (OpenID Connect)", {
        "kind": "OIDC", "client_id": "tinypki", "client_secret": "0123456789abcdef0123456789abcdef",
        "scopes": "openid profile email", "issuer": "https://sso.example.com/realms/example",
        "mapping": {**_OIDC_MAPPING, "groups": "realm_access.roles"}}),
}
_UPDATE_EXAMPLES = examples(**_EXAMPLES)
_CREATE_EXAMPLES = examples(**{key: (summary, {"name": summary.partition(" ")[0], **value})
                               for key, (summary, value) in _EXAMPLES.items()})
ProviderName = Annotated[str, Path(examples=["GitHub"])]


def _get_provider(session: Session, name: str) -> IdentityProvider:
    provider = session.get(IdentityProvider, name)

    if not provider:
        raise TinyPKIError(404, TinyPKIErrorReason.OBJECT_NOT_FOUND)

    return provider


def _save(session: Session, provider: IdentityProvider, body: ProviderUpdateRequest, request: Request) -> IdentityProvider:
    for key, value in body.model_dump(exclude={"name", "client_secret"}).items():
        setattr(provider, key, value)

    if body.client_secret:
        provider.client_secret_jwe = encrypt_client_secret(body.client_secret)

    session.add(provider)
    session.commit()
    session.refresh(provider)
    app_logger.info("Identity provider saved", name=provider.name, by=request.state.auth_client_cert["identity"])
    return provider


@router.get("/api/identity-providers", summary="List identity providers")
def route_api_list_identity_providers(session: Session = Depends(get_session)) -> ListProvidersResponse:
    """Services that collaborators can sign in with to get a certificate. They never give access to the panel by themselves."""
    return ListProvidersResponse(redirect_uri=redirect_uri(), providers=list(session.exec(
        select(IdentityProvider).order_by(IdentityProvider.name)).all()))


@router.post("/api/identity-providers", status_code=201, summary="Add an identity provider",
             dependencies=_NEEDS_SIGN_IN, responses=errors(_DISABLED, (409, TinyPKIErrorReason.IDENTITY_PROVIDER_EXISTS)))
def route_api_create_identity_provider(
        body: Annotated[ProviderCreateRequest, Body(openapi_examples=_CREATE_EXAMPLES)], request: Request,
        session: Session = Depends(get_session)) -> ProviderOut:
    check_kind_enabled(body.kind)

    if session.get(IdentityProvider, body.name):
        raise TinyPKIError(409, TinyPKIErrorReason.IDENTITY_PROVIDER_EXISTS)

    return _save(session, IdentityProvider(name=body.name), body, request)


@router.put("/api/identity-providers/{name:path}", summary="Change an identity provider",
            dependencies=_NEEDS_SIGN_IN, responses=errors(_DISABLED, (404, TinyPKIErrorReason.OBJECT_NOT_FOUND)))
def route_api_update_identity_provider(
        name: ProviderName, body: Annotated[ProviderUpdateRequest, Body(openapi_examples=_UPDATE_EXAMPLES)],
        request: Request, session: Session = Depends(get_session)) -> ProviderOut:
    provider = _get_provider(session, name)
    check_kind_enabled(provider.kind)
    check_kind_enabled(body.kind)
    out = _save(session, provider, body, request)
    # accounts belong to its issuer
    forget_decisions()
    return out


class ProviderUsage(BaseModel):
    blueprints: list[str] = Field(examples=[["members"]], description="Available without an invitation to its users")
    pending_invitations: int = Field(examples=[2], description="Not redeemed yet, and require signing in with it")
    valid_certificates: int = Field(examples=[14], description="Obtained by accounts that last signed in with it, without "
                                                               "the ones of panel users")
    panel_certificates: int = Field(examples=[0], description="The same accounts' certificates with names of panel users")


def _pending_invitations(session: Session, name: str) -> list[int]:
    pending = session.exec(select(TinyInvitation).where(
        TinyInvitation.status.in_([InvitationStatus.CREATED, InvitationStatus.OPENED]),
        TinyInvitation.expires_at > utc_now(), TinyInvitation.sign_in.is_not(None))).all()
    return [i.id for i in pending if i.sign_in["provider"] == name]


def _account_ids(session: Session, name: str) -> list[int]:
    return list(session.exec(select(Account.id).where(Account.provider_name == name)).all())


@router.get("/api/identity-providers/{name:path}/usage", summary="What deleting an identity provider would affect",
            responses=errors((404, TinyPKIErrorReason.OBJECT_NOT_FOUND)))
def route_api_identity_provider_usage(name: ProviderName, session: Session = Depends(get_session)) -> ProviderUsage:
    _get_provider(session, name)
    ordinary, panel = split_by_panel_access(session, _account_ids(session, name))
    return ProviderUsage(blueprints=[b.name for b, _ in self_service_blueprints(session, name)],
                         pending_invitations=len(_pending_invitations(session, name)),
                         valid_certificates=len(ordinary), panel_certificates=len(panel))


@router.delete("/api/identity-providers/{name:path}", status_code=204, summary="Delete an identity provider",
               responses=errors((400, TinyPKIErrorReason.UNABLE_TO_DELETE_RESOURCE_HAS_DEPENDENCIES),
                                (404, TinyPKIErrorReason.OBJECT_NOT_FOUND), *REVOCATION_ERRORS))
async def route_api_delete_identity_provider(
        name: ProviderName, request: Request,
        revoke_certificates: Annotated[bool, Query(
            description="Also revoke the valid certificates of accounts that last signed in with it (reason: "
                        "affiliationChanged), except those of panel users")] = False,
        session: Session = Depends(get_session)):
    """
    Nobody can get a certificate with it any more: blueprints that were available to its users without an invitation can
    only be used for invitations from now on, and pending invitations that require signing in with it are deleted.
    Certificates that were issued stay valid, unless revoke_certificates is set. If revoking fails, the provider remains,
    without the blueprints and invitations, and the request can be repeated. Not possible while an access group has a rule
    with it.
    """
    provider = _get_provider(session, name)
    check_not_in_groups(session, "identity_providers", name)
    account_ids = _account_ids(session, name)

    # first, so that no certificate is issued after the existing ones have been looked up
    blueprints = [b for b, _ in self_service_blueprints(session, name)]

    for blueprint in blueprints:
        blueprint.self_service = None
        session.add(blueprint)

    session.commit()
    blueprint_names = [b.name for b in blueprints]

    for account_id in account_ids:
        cancel_pending(session, account_id)

    invitations = _pending_invitations(session, name)

    for invitation_id in invitations:
        try:
            await delete_invitation(session, invitation_id)
        except TinyPKIError:
            # redeemed in the meantime
            pass

    revoked = await revoke_account_certificates(session, account_ids, except_panel_users=True) if revoke_certificates else []

    session.delete(provider)
    session.commit()
    app_logger.info("Identity provider deleted", name=name, blueprints=blueprint_names, deleted_invitations=invitations,
                    revoked_certificates=revoked, by=request.state.auth_client_cert["identity"])


class TestStartResponse(BaseModel):
    url: str = Field(examples=["https://github.com/login/oauth/authorize?response_type=code&client_id=Iv23liAbCdEfGh123456"],
                     description="To be opened in the same browser")


@router.post("/api/identity-providers/{name:path}/test", summary="Try signing in with an identity provider",
             dependencies=_NEEDS_SIGN_IN,
             responses=errors(_DISABLED, (404, TinyPKIErrorReason.OBJECT_NOT_FOUND), (502, TinyPKIErrorReason.SIGN_IN_FAILED)))
async def route_api_test_identity_provider(name: ProviderName, response: Response,
                                           session: Session = Depends(get_session)) -> TestStartResponse:
    """
    Gives no certificate. Sets a cookie; after signing in at the returned address, the browser comes back to the panel and
    /api/identity-provider-test has the result.
    """
    check_kind_enabled(_get_provider(session, name).kind)
    enrollment = start_enrollment(session, response, EnrollmentKind.TEST, provider_name=name)
    return TestStartResponse(url=await begin_sign_in(session, enrollment))


class TestResultResponse(BaseModel):
    provider: str = Field(examples=["GitHub"])
    error: Optional[str] = Field(examples=[None])
    profile: Optional[Profile] = Field(description="What the mapping made of the data", examples=[{
        "issuer": "https://github.com/login/oauth/authorize", "id": "583231", "username": "janusz", "name": "Janusz Kowalski",
        "email": "janusz@example.com", "email_verified": True, "groups": ["example-org"], "custom": {}}])
    data: Optional[dict] = Field(description="What the provider sent", examples=[{
        "user": {"id": 583231, "login": "janusz", "name": "Janusz Kowalski"},
        "emails": [{"email": "janusz@example.com", "primary": True, "verified": True}], "orgs": [{"login": "example-org"}]}])


@router.get("/api/identity-provider-test", summary="Result of the last test of an identity provider",
            dependencies=_NEEDS_SIGN_IN, responses=errors(_DISABLED, (403, TinyPKIErrorReason.ENROLLMENT_EXPIRED)))
def route_api_identity_provider_test(request: Request, session: Session = Depends(get_session)) -> TestResultResponse:
    """Of the one made in the same browser."""
    enrollment = get_enrollment(session, request, EnrollmentKind.TEST)
    return TestResultResponse(provider=enrollment.provider_name, error=enrollment.error, profile=enrollment.profile,
                              data=enrollment.raw)


@router.get("/api/identity-provider-test/callback", summary="Where the portal passes on the provider's answer to a test",
            status_code=303, dependencies=_NEEDS_SIGN_IN, response_class=Response, responses=errors(_DISABLED))
async def route_api_identity_provider_test_callback(
        request: Request,
        state: Optional[str] = None, code: Optional[str] = None, error: Optional[str] = None, iss: Optional[str] = None,
        session: Session = Depends(get_session)
):
    """For browsers: goes on to the panel's page with the result."""
    enrollment = find_enrollment(session, request)

    if enrollment and enrollment.kind is EnrollmentKind.TEST:
        check_enrollment_enabled(session, enrollment)

        with suppress(TinyPKIError):
            await finish_sign_in(session, enrollment, state=state, code=code, error=error, issuer=iss)

    return Response(status_code=303, headers={"Location": "/identity-providers?tested"})
