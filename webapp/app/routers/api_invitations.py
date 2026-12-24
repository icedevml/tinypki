from datetime import datetime
from typing import Annotated, Optional, List

from fastapi import APIRouter, Body, Depends, Path, Query, HTTPException, Request
from pydantic import BaseModel, Field
from sqlmodel import Session, select, or_

from ..dbmodels.tinypki import KeygenFlow, InvitationStatus, TinyInvitation, TinyBlueprint, SubjectMode
from ..dependencies import get_session
from ..internal.api_examples import REDEEM_CODE, SERIAL_NO, detail_errors, examples
from ..internal.invitation_logic import create_invitation, delete_invitation
from ..internal.exc import TinyPKIError, TinyPKIErrorReason
from ..internal.validators import DNSNameStr, Duration, EmailStr, SubjectAltName

router = APIRouter()


class ReqSimpleDNS(BaseModel):
    name: DNSNameStr = Field(examples=["server.example.com"])


class ReqSimpleEmail(BaseModel):
    name: EmailStr = Field(examples=["janusz@example.com"])


class ReqDefault(BaseModel):
    subject_common_name: str = Field(examples=["server.example.com"], description="May be empty if there is a SAN")
    subject_alt_names: list[SubjectAltName] = Field(
        examples=[["dns:server.example.com", "ip:10.0.0.15"]])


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

    # a misspelled or outdated field must not silently turn into the blueprint's default
    model_config = {"extra": "forbid"}


class InvitationCreateResponse(BaseModel):
    id: int = Field(examples=[42])
    subject_common_name: Optional[str] = Field(examples=[None])
    subject_alt_names: list[str] = Field(examples=[["email:janusz@example.com"]])
    grants_admin: bool = Field(examples=[False])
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
    grants_admin: bool = Field(examples=[False], description="The invitation's identity is a TinyPKI administrator; taken from the "
                                           "blueprint when the invitation was created")

    status: InvitationStatus = Field(examples=[InvitationStatus.ISSUED])
    created_at: datetime = Field(examples=["2026-02-26T14:40:02.118254"])
    expires_at: datetime = Field(examples=["2026-03-05T14:40:02.118254"])

    serial_no: Optional[str] = Field(examples=[SERIAL_NO], description="The issued certificate; null before that")
    keygen_flow: Optional[KeygenFlow] = Field(examples=[KeygenFlow.CLIENT_SIDE], description="How the key was generated")
    error_message: Optional[str] = Field(examples=[None], description="Why the certificate couldn't be issued")

    model_config = {"from_attributes": True}


class ListInvitationsResponse(BaseModel):
    invitations: list[InvitationOut]


@router.get("/api/invitations", summary="List invitations")
def route_api_list_invitations(
        before_id: Optional[int] = Query(default=None, description="Only older ones than this id, for the next page"),
        subject: Optional[str] = Query(default=None, description="Exact Common Name, or a SAN with its type, "
                                                              "e.g. email:janusz@example.com"),
        session: Session = Depends(get_session)
) -> ListInvitationsResponse:
    """Up to 100 invitations, newest first. The codes are never returned."""
    query = select(TinyInvitation) \
        .order_by(TinyInvitation.id.desc())

    if before_id is not None:
        query = query.where(TinyInvitation.id < before_id)

    if subject is not None:
        query = query.where(or_(
            TinyInvitation.subject_common_name == subject,
            TinyInvitation.subject_alt_names.any(subject),
        ))

    invitations = list(session.exec(query.limit(100)).all())
    return ListInvitationsResponse(invitations=invitations)


@router.post("/api/invitations/{blueprint_name:path}", summary="Create an invitation", responses=detail_errors(
    (400, "Blueprint 'employees' requires subject_mode SIMPLE_EMAIL"),
    (400, TinyPKIErrorReason.NAME_RESERVED.value),
    (400, f"{TinyPKIErrorReason.UNACCEPTABLE_CERT_DURATION.value} It allows 5m to 8760h."),
    (404, "Blueprint not found"),
    (409, TinyPKIErrorReason.ADMIN_NAME_HAS_CERTIFICATES.value),
))
async def api_create_invitation(
    blueprint_name: Annotated[str, Path(examples=["employees"])],
    body: Annotated[InvitationCreateRequest, Body(openapi_examples=_CREATE_EXAMPLES)],
    request: Request,
    session: Session = Depends(get_session),
) -> InvitationCreateResponse:
    """
    The blueprint decides whether the invitation is an administrator's. If it is, the invitation's identity (its CN, or
    else the first DNS/e-mail SAN) becomes a TinyPKI administrator, and the certificate can sign in to the panel.
    The code is returned only once.
    """
    try:
        blueprint = session.get_one(TinyBlueprint, blueprint_name)
    except Exception:
        raise HTTPException(status_code=404, detail="Blueprint not found")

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

            if not cn and not sans:
                raise HTTPException(422, "A Common Name or at least one subject alternative name is required")

        case _:
            raise HTTPException(500, "Unsupported subject_mode")

    try:
        invitation, redeem_code = await create_invitation(
            session, blueprint, body.not_after or blueprint.not_after, cn, sans,
            created_by=request.state.auth_client_cert["identity"], invitation_validity=body.invitation_validity,
        )
    except TinyPKIError as e:
        raise HTTPException(status_code=e.status_code, detail=e.message)

    return InvitationCreateResponse(
        id=invitation.id,
        subject_common_name=invitation.subject_common_name,
        subject_alt_names=invitation.subject_alt_names,
        grants_admin=invitation.grants_admin,
        redeem_code=redeem_code,
        expires_at=invitation.expires_at.isoformat(),
    )


@router.delete("/api/invitations/{invitation_id}", status_code=204, summary="Delete an invitation", responses=detail_errors(
    (400, TinyPKIErrorReason.UNABLE_TO_DELETE_RESOURCE_HAS_DEPENDENCIES.value),
    (404, TinyPKIErrorReason.OBJECT_NOT_FOUND.value),
))
async def api_delete_invitation(
    invitation_id: Annotated[int, Path(examples=[42])],
    session: Session = Depends(get_session),
):
    """Its code stops working. Invitations whose certificate was issued can't be deleted."""
    try:
        await delete_invitation(session, invitation_id)
    except TinyPKIError as e:
        raise HTTPException(status_code=e.status_code, detail=e.reason.value)
