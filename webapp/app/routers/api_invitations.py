from datetime import datetime
from typing import Annotated, Optional, List

from fastapi import APIRouter, Body, Depends, Path, Query, HTTPException, Request
from pydantic import BaseModel, Field, model_validator
from sqlmodel import Session, select, or_

from ..config import REQUIRE_CODE
from ..dbmodels.tinypki import Account, AdminRole, IdentityProvider, KeygenFlow, InvitationStatus, TinyInvitation, TinyBlueprint, SubjectMode
from ..dependencies import get_session
from ..internal.access import is_operator, operator_access
from ..internal.api_examples import REDEEM_CODE, SERIAL_NO, detail_errors, examples
from ..internal.features import Feature, check_code_required, check_provider_enabled, enabled_providers, needs_any
from ..internal.invitation_logic import create_invitation, delete_invitation, get_deletable_invitation
from ..internal.messages import email_configured, sms_configured
from ..internal.exc import TinyPKIError, TinyPKIErrorReason
from ..internal.validators import DNSNameStr, Duration, EmailStr, NonEmptyStr, PhoneNumber, SubjectAltName

router = APIRouter()


class ReqSimpleDNS(BaseModel):
    name: DNSNameStr = Field(examples=["server.example.com"])


class ReqSimpleEmail(BaseModel):
    name: EmailStr = Field(examples=["janusz@example.com"])


class ReqDefault(BaseModel):
    subject_common_name: str = Field(examples=["server.example.com"], description="May be empty. Only for showing: it gives access to nothing")
    subject_alt_names: list[SubjectAltName] = Field(
        examples=[["dns:server.example.com", "ip:10.0.0.15"]], description="At least one")


class RequiredSignIn(BaseModel):
    provider: str = Field(examples=["GitHub"], description="Identity provider that the recipient signs in with")
    username: Optional[NonEmptyStr] = Field(default=None, examples=["janusz"], description="Only with this username")
    email: Optional[EmailStr] = Field(
        default=None, examples=[None], description="Only with an account that has this e-mail address. If the provider "
                                                   "doesn't vouch for it, a code is sent to it")

    model_config = {"extra": "forbid"}

    @model_validator(mode="after")
    def check_account(self):
        if self.username and self.email:
            raise ValueError("either a username or an e-mail address, not both")

        return self


class InvitationCreateRequest(BaseModel):
    subject_mode: SubjectMode = Field(examples=[SubjectMode.SIMPLE_EMAIL], description="The blueprint's one")
    req_simple_dns: ReqSimpleDNS | None = Field(default=None, description="For SIMPLE_DNS")
    req_simple_email: ReqSimpleEmail | None = Field(default=None, description="For SIMPLE_EMAIL")
    req_default: ReqDefault | None = Field(default=None, description="For DEFAULT")

    not_after: Optional[Duration] = Field(
        default=None, description="How long the certificate will be valid after it's issued, e.g. 12h, 90d or 1y. "
                                  "null: the blueprint's default")
    invitation_validity: Optional[Duration] = Field(
        default=None, description="How long the invitation can be redeemed, e.g. 30m, 24h or 7d. "
                                  "null: the blueprint's default")

    verify_email: Optional[EmailStr] = Field(
        default=None, examples=[None], description="Besides the invitation code, the recipient needs a one-time code sent "
                                                   "to this address (or an account of a provider that vouches for it)")
    verify_phone: Optional[PhoneNumber] = Field(
        default=None, examples=[None], description="The same with an SMS, e.g. +48 123 456 789")
    sign_in: Optional[RequiredSignIn] = Field(
        default=None, description="Besides the invitation code, the recipient has to sign in with an identity provider")

    # a misspelled or outdated field must not silently turn into the blueprint's default
    model_config = {"extra": "forbid"}


class InvitationCreateResponse(BaseModel):
    id: int = Field(examples=[42])
    subject_common_name: Optional[str] = Field(examples=[None])
    subject_alt_names: list[str] = Field(examples=[["email:janusz@example.com"]])
    grants_role: Optional[AdminRole] = Field(examples=[None])
    redeem_code: str = Field(examples=[REDEEM_CODE], description="For the invited person; can't be read again")
    expires_at: str = Field(examples=["2026-03-05T14:40:02.118254"])


_CREATE_EXAMPLES = examples(
    email=("Blueprint with the subject mode SIMPLE_EMAIL", {
        "subject_mode": "SIMPLE_EMAIL", "req_simple_email": {"name": "janusz@example.com"}}),
    dns=("SIMPLE_DNS, with other validity periods than the blueprint's", {
        "subject_mode": "SIMPLE_DNS", "req_simple_dns": {"name": "server.example.com"},
        "not_after": "90d", "invitation_validity": "12h"}),
    default=("DEFAULT: any names", {
        "subject_mode": "DEFAULT", "req_default": {
            "subject_common_name": "server.example.com",
            "subject_alt_names": ["dns:server.example.com", "ip:10.0.0.15", "uri:https://server.example.com"]}}),
    verified=("With a code sent by e-mail and an account at an identity provider", {
        "subject_mode": "SIMPLE_EMAIL", "req_simple_email": {"name": "janusz@example.com"},
        "verify_email": "janusz@example.com", "sign_in": {"provider": "GitHub", "username": "janusz"}}),
    administrator=("An administrator (blueprint \"admin\")", {
        "subject_mode": "DEFAULT", "req_default": {
            "subject_common_name": "anna-admin", "subject_alt_names": ["dns:anna-admin"]}}),
)


class InvitationOut(BaseModel):
    id: int = Field(examples=[42])

    blueprint_name: str = Field(examples=["employees"])

    subject_common_name: Optional[str] = Field(examples=[None])
    subject_alt_names: List[str] = Field(examples=[["email:janusz@example.com"]])
    not_after: str = Field(examples=["1y"], description="How long the certificate is valid after it's issued")
    grants_role: Optional[AdminRole] = Field(
        examples=[None], description="The invitation's identity became a user of the panel with this role; taken from the "
                                     "blueprint when the invitation was created")
    created_by: Optional[str] = Field(examples=["tinyadmin"], description="null: bootstrap, the command line or self-service")
    verify_email: Optional[str] = Field(examples=[None])
    verify_phone: Optional[str] = Field(examples=[None])
    sign_in: Optional[RequiredSignIn] = Field()
    self_service: bool = Field(examples=[False], description="There was no invitation: the account got the certificate "
                                                             "by signing in with an identity provider")
    account: Optional[str] = Field(default=None, examples=[None], description="Who redeemed it, if they signed in with an "
                                                                              "identity provider")

    status: InvitationStatus = Field(examples=[InvitationStatus.ISSUED])
    created_at: datetime = Field(examples=["2026-02-26T14:40:02.118254"])
    expires_at: datetime = Field(examples=["2026-03-05T14:40:02.118254"])

    serial_no: Optional[str] = Field(examples=[SERIAL_NO], description="The issued certificate; null before that")
    keygen_flow: Optional[KeygenFlow] = Field(examples=[KeygenFlow.CLIENT_SIDE], description="How the key was generated")
    error_message: Optional[str] = Field(examples=[None], description="Why the certificate couldn't be issued")

    model_config = {"from_attributes": True}


class ListInvitationsResponse(BaseModel):
    invitations: list[InvitationOut]


class InvitationOptionsResponse(BaseModel):
    identity_providers: list[str] = Field(examples=[["GitHub"]], description="For sign_in")
    disabled_identity_providers: list[str] = Field(
        examples=[[]], description="Can't be used, because their protocol is turned off in this installation")
    email: bool = Field(examples=[True], description="TinyPKI can send e-mails, for verify_email")
    phone: bool = Field(examples=[True], description="TinyPKI can send SMS, for verify_phone")


@router.get("/api/invitation-options", summary="What invitations can require besides their code")
@operator_access
def route_api_invitation_options(session: Session = Depends(get_session)) -> InvitationOptionsResponse:
    names, enabled = session.exec(select(IdentityProvider.name).order_by(IdentityProvider.name)).all(), enabled_providers(session)

    return InvitationOptionsResponse(
        identity_providers=[n for n in names if n in enabled],
        disabled_identity_providers=[n for n in names if n not in enabled],
        email=email_configured(), phone=sms_configured())


@router.get("/api/invitations", summary="List invitations")
@operator_access
def route_api_list_invitations(
        before_id: Optional[int] = Query(default=None, description="Only older ones than this id, for the next page"),
        subject: Optional[str] = Query(default=None, description="Exact Common Name, or a SAN with its type, "
                                                              "e.g. email:janusz@example.com"),
        session: Session = Depends(get_session)
) -> ListInvitationsResponse:
    """Up to 100 invitations, newest first. The codes are never returned."""
    query = select(TinyInvitation, Account) \
        .outerjoin(Account, Account.id == TinyInvitation.account_id) \
        .order_by(TinyInvitation.id.desc())

    if before_id is not None:
        query = query.where(TinyInvitation.id < before_id)

    if subject is not None:
        query = query.where(or_(
            TinyInvitation.subject_common_name == subject,
            TinyInvitation.subject_alt_names.any(subject),
        ))

    invitations = []

    for invitation, account in session.exec(query.limit(100)).all():
        out = InvitationOut.model_validate({
            **invitation.model_dump(), "account": account and f"{account.username or account.email or account.subject} "
                                                              f"({account.provider_name})"})
        invitations.append(out)

    return ListInvitationsResponse(invitations=invitations)


@router.post("/api/invitations/{blueprint_name:path}", summary="Create an invitation",
             dependencies=[Depends(needs_any(Feature.INVITATIONS))], responses=detail_errors(
    (403, TinyPKIErrorReason.FEATURE_DISABLED.value),
    (403, TinyPKIErrorReason.CODE_REQUIRED.value),
    (400, "Blueprint 'employees' requires subject_mode SIMPLE_EMAIL"),
    (400, TinyPKIErrorReason.NAME_RESERVED.value),
    (400, f"{TinyPKIErrorReason.UNACCEPTABLE_CERT_DURATION.value} It allows 5m to 8760h."),
    (400, TinyPKIErrorReason.CHANNEL_NOT_CONFIGURED.value),
    (403, TinyPKIErrorReason.BLUEPRINT_NOT_FOR_OPERATORS.value),
    (404, "Blueprint not found"),
    (409, TinyPKIErrorReason.PANEL_ROLE_DIFFERS.value),
    (409, TinyPKIErrorReason.ADMIN_NAME_HAS_CERTIFICATES.value),
))
@operator_access
async def api_create_invitation(
    blueprint_name: Annotated[str, Path(examples=["employees"])],
    body: Annotated[InvitationCreateRequest, Body(openapi_examples=_CREATE_EXAMPLES)],
    request: Request,
    session: Session = Depends(get_session),
) -> InvitationCreateResponse:
    """
    The blueprint decides whether the invitation gives access to the panel. If it does, the invitation's identity (its
    first DNS or e-mail SAN) becomes a user of the panel, and the certificate can sign in to it.
    The code is returned only once.
    """
    try:
        blueprint = session.get_one(TinyBlueprint, blueprint_name)
    except Exception:
        raise HTTPException(status_code=404, detail="Blueprint not found")

    if is_operator(request) and not (blueprint.available_to_operators and not blueprint.grants_role):
        raise HTTPException(403, TinyPKIErrorReason.BLUEPRINT_NOT_FOR_OPERATORS.value)

    check_code_required(email=body.verify_email, phone=body.verify_phone, sign_in=body.sign_in and body.sign_in.model_dump())

    if REQUIRE_CODE and body.sign_in and body.sign_in.email and not email_configured():
        raise HTTPException(400, TinyPKIErrorReason.CHANNEL_NOT_CONFIGURED.value)

    if (body.verify_email and not email_configured()) or (body.verify_phone and not sms_configured()):
        raise HTTPException(400, TinyPKIErrorReason.CHANNEL_NOT_CONFIGURED.value)

    if body.sign_in and not session.get(IdentityProvider, body.sign_in.provider):
        raise HTTPException(400, TinyPKIErrorReason.NO_SUCH_IDENTITY_PROVIDER.value)

    if body.sign_in:
        check_provider_enabled(session, body.sign_in.provider)

    if body.subject_mode != blueprint.subject_mode:
        raise HTTPException(400, f"Blueprint '{blueprint_name}' requires subject_mode {blueprint.subject_mode.value}")

    match body.subject_mode:
        case SubjectMode.SIMPLE_DNS:
            if not body.req_simple_dns:
                raise HTTPException(422, "req_simple_dns is required for SIMPLE_DNS subject_mode")
            cn = None
            sans = [f"dns:{body.req_simple_dns.name}"]

        case SubjectMode.SIMPLE_EMAIL:
            if not body.req_simple_email:
                raise HTTPException(422, "req_simple_email is required for SIMPLE_EMAIL subject_mode")
            cn = None
            sans = [f"email:{body.req_simple_email.name}"]

        case SubjectMode.DEFAULT:
            if not body.req_default:
                raise HTTPException(422, "req_default is required for DEFAULT subject_mode")
            cn = body.req_default.subject_common_name.strip() or None
            sans = body.req_default.subject_alt_names

            if not sans:
                raise HTTPException(422, TinyPKIErrorReason.ALT_NAME_REQUIRED.value)

        case _:
            raise HTTPException(500, "Unsupported subject_mode")

    try:
        invitation, redeem_code = await create_invitation(
            session, blueprint, body.not_after or blueprint.not_after, cn, sans,
            created_by=request.state.auth_client_cert["identity"], invitation_validity=body.invitation_validity,
            verify_email=body.verify_email, verify_phone=body.verify_phone,
            sign_in=body.sign_in and body.sign_in.model_dump(),
        )
    except TinyPKIError as e:
        raise HTTPException(status_code=e.status_code, detail=e.message)

    return InvitationCreateResponse(
        id=invitation.id,
        subject_common_name=invitation.subject_common_name,
        subject_alt_names=invitation.subject_alt_names,
        grants_role=invitation.grants_role,
        redeem_code=redeem_code,
        expires_at=invitation.expires_at.isoformat(),
    )


@router.delete("/api/invitations/{invitation_id}", status_code=204, summary="Delete an invitation", responses=detail_errors(
    (400, TinyPKIErrorReason.UNABLE_TO_DELETE_RESOURCE_HAS_DEPENDENCIES.value),
    (403, TinyPKIErrorReason.PANEL_USER_PROTECTED.value),
    (404, TinyPKIErrorReason.OBJECT_NOT_FOUND.value),
))
@operator_access
async def api_delete_invitation(
    invitation_id: Annotated[int, Path(examples=[42])],
    request: Request,
    session: Session = Depends(get_session),
):
    """Its code stops working. Invitations whose certificate was issued can't be deleted.
    Operators can't delete invitations to the panel."""
    try:
        if is_operator(request) and (await get_deletable_invitation(session, invitation_id)).grants_role:
            raise TinyPKIError(403, TinyPKIErrorReason.PANEL_USER_PROTECTED)

        await delete_invitation(session, invitation_id)
    except TinyPKIError as e:
        raise HTTPException(status_code=e.status_code, detail=e.reason.value)
