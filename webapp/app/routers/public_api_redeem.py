from typing import Annotated, List, Literal, Optional

from cryptography import x509
from cryptography.hazmat.primitives._serialization import Encoding
from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import update
from sqlmodel import Session

from ..config import TINYPKI_ADMIN_URL, TINYPKI_REDEEM_RATE_LIMIT
from ..dbmodels.tinypki import EnrollmentKind, TinyInvitation, KeygenFlow, InvitationStatus
from ..indexer import indexer
from ..internal.api_examples import (CERT_PEM, CSR_PEM, INTERMEDIATE_PEM, PKCS12, REDEEM_CODE, REDEEM_TOKEN,
                                     detail_errors, errors)
from ..internal.duration import to_go_duration
from ..internal.enrollment import (TEST_STATE, Step, begin_sign_in, check_verification_code, complete_invitation, complete_self_service,
                                   end_enrollment, enrollment_invitation, enrollment_profile, find_enrollment, finish_sign_in,
                                   get_enrollment, invitation_steps, is_code_confirmed, is_test_under_way, needs_enrollment,
                                   self_service_blueprints, self_service_offers, send_verification_code, start_enrollment)
from ..internal.exc import RedeemRequestError, TinyPKIError, TinyPKIErrorReason
from ..internal.features import (DISABLED, SIGN_IN, Feature, check_any_enabled, check_enrollment_enabled, check_invitation_enabled,
                                 check_provider_enabled, enabled_providers, needs_any)
from ..internal.invitation_logic import check_invitation_names
from ..internal.key_spec import KeySpec
from ..internal.portal import off_the_loop
from ..internal.rate_limit import RateLimit
from ..internal.redeem_helpers import make_pkcs12_password
from ..internal.redeem_logic import lock_invitation, decrypt_invitation_jwk_provisioner, \
    create_api_redeem_token, find_invitation, do_redeem_code, read_api_redeem_token, redeeming
from ..stepapi.sign import sign_cert, CSR

# every step of redeeming; the codes are too long to guess, the limit keeps the load of trying down
router = APIRouter(dependencies=[Depends(needs_any(Feature.INVITATIONS, *SIGN_IN)), Depends(RateLimit(TINYPKI_REDEEM_RATE_LIMIT))],
                   responses=errors((403, TinyPKIErrorReason.REDEEM_CODE_EXPIRED), (403, TinyPKIErrorReason.FEATURE_DISABLED),
                                    (403, TinyPKIErrorReason.CODE_REQUIRED),
                                    (429, TinyPKIErrorReason.RATE_LIMITED), (503, TinyPKIErrorReason.PORTAL_BUSY)))

# The page reads these again and again, and nothing here can be guessed, so the limit is higher. Together, because it's one page
progress_router = APIRouter(dependencies=[Depends(RateLimit(TINYPKI_REDEEM_RATE_LIMIT * 4))],
                            responses=errors((429, TinyPKIErrorReason.RATE_LIMITED), (503, TinyPKIErrorReason.PORTAL_BUSY)))


def _errors(message: str) -> dict:
    return errors((400, (TinyPKIErrorReason.INVALID_REQUEST, message)), (500, TinyPKIErrorReason.CERT_ISSUANCE_ERROR)) \
        | detail_errors((401, "Invalid token."))


class RedeemInitRequestData(BaseModel):
    redeem_code: str = Field(
        # anything else can't be a code: refused before it's looked up
        pattern=r"^[A-Z0-9]{4}(-[A-Z0-9]{4}){4}$",
        examples=[REDEEM_CODE],
        description="Invitation code as received from the system operator."
    )


class RedeemInitRequirements(BaseModel):
    keygen_flow: str = Field(examples=["CLIENT_SIDE", "SERVER_SIDE"])
    key_algorithm: str = Field(examples=["ECDSA/P-384/SHA-384"])
    key_spec: dict = Field(examples=[{
        "algorithm": "ECDSA",
        "curve": "P-384",
        "hash_algorithm": "SHA-384"
    }])
    cn: Optional[str] = Field(examples=[None], description="Common Name the CSR has to contain; null: an empty subject")
    sans: list[str] = Field(examples=[["email:janusz@example.com"]])
    not_after: str = Field(examples=["1y"], description="How long the certificate will be valid, e.g. 12h, 90d or 1y")


class StepOut(BaseModel):
    type: Literal["SIGN_IN", "EMAIL", "PHONE"] = Field(examples=["EMAIL"])
    id: str = Field(examples=["0f2b6a51c3de9a47"], description="For /send-code and /verify-code")
    provider: Optional[str] = Field(examples=[None], description="SIGN_IN: the identity provider to sign in with")
    hint: Optional[str] = Field(examples=["j•••@example.com"], description="EMAIL, PHONE: where the code will be sent")


def _steps_out(steps: list[Step]) -> list[StepOut]:
    return [StepOut(type=s.type, id=s.id, provider=s.provider, hint=s.hint) for s in steps]


class RedeemInitResponseData(BaseModel):
    steps: list[StepOut] = Field(
        default=[], examples=[[]],
        description="What the recipient has to do first, in a browser: the session cookie set by this response keeps the "
                    "progress (see /public/api/redeem/session). When it's empty, everything below is present")
    requirements: Optional[RedeemInitRequirements] = Field(default=None)
    pkcs12_password: Optional[str] = Field(
        default=None,
        examples=[None, "wy3xcz97pdvp4k7m"],
        description="For SERVER_SIDE: what the PKCS#12 file will be encrypted with"
    )
    token: Optional[str] = Field(
        default=None,
        examples=[REDEEM_TOKEN]
    )


class RedeemWithCSRRequestData(BaseModel):
    token: str = Field(
        examples=[REDEEM_TOKEN],
        description="Token received from the /public/api/redeem/init endpoint."
    )
    csr: str = Field(
        examples=[CSR_PEM],
        description="PKCS#10 Certificate Signing Request (CSR) conformant with the requirements specified by the server."
    )


class RedeemServerSideRequestData(BaseModel):
    token: str = Field(
        examples=[REDEEM_TOKEN],
        description="Token received from the /public/api/redeem/init endpoint."
    )


@router.post(
    "/public/api/redeem/init",
    response_model=RedeemInitResponseData,
    summary="Begin the certificate retrieval process using an invitation code.",
    dependencies=[Depends(needs_any(Feature.INVITATIONS))],
    responses={
        200: {"description": "Certificate retrieval process details"}
    }
)
@off_the_loop
async def route_public_api_redeem_init(
        data: RedeemInitRequestData,
        response: Response,
        session: Session
):
    invitation = find_invitation(session, data.redeem_code)
    check_invitation_enabled(session, invitation)

    if needs_enrollment(invitation):
        enrollment = start_enrollment(session, response, EnrollmentKind.INVITATION, invitation_id=invitation.id,
                                      provider_name=(invitation.sign_in or {}).get("provider"))
        return RedeemInitResponseData(steps=_steps_out(invitation_steps(enrollment, invitation)))

    return _begin_redeeming(invitation)


def _begin_redeeming(invitation: TinyInvitation, account_id: Optional[int] = None,
                     code_confirmed: bool = False) -> RedeemInitResponseData:
    out = {
        "requirements": {
            "keygen_flow": invitation.blueprint.keygen_flow.name,
            "key_algorithm": invitation.blueprint.key_algorithm,
            "key_spec": KeySpec.from_string(invitation.blueprint.key_algorithm).to_dict(),
            "cn": invitation.subject_common_name,
            "sans": invitation.subject_alt_names,
            "not_after": invitation.not_after,
        }
    }

    if invitation.blueprint.keygen_flow == KeygenFlow.SERVER_SIDE:
        pkcs12_password = make_pkcs12_password(length=16)
        token = create_api_redeem_token(invitation, "invite-redeem-server-side", pkcs12_password, account_id, code_confirmed)

        out.update({
            "pkcs12_password": pkcs12_password,
            "token": token
        })
        return RedeemInitResponseData(**out)
    elif invitation.blueprint.keygen_flow == KeygenFlow.CLIENT_SIDE:
        token = create_api_redeem_token(invitation, "invite-redeem-client-side", account_id=account_id,
                                        code_confirmed=code_confirmed)

        out.update({
            "token": token
        })
        return RedeemInitResponseData(**out)
    else:
        raise ValueError("Unsupported KeygenFlow type: " + invitation.blueprint.keygen_flow.name)


class RedeemClientSideResponseData(BaseModel):
    certChain: str = Field(examples=[CERT_PEM + INTERMEDIATE_PEM], description="Certificate chain (PEM-formatted string)")


@router.post(
    "/public/api/redeem/client-side",
    response_model=RedeemClientSideResponseData,
    summary="Submit a locally-generated PKCS#10 Certificate Signing Request (CSR) to redeem the certificate.",
    responses={
        200: {"description": "The issued X.509 certificate together with the intermediate certificate chain."},
        **_errors("The CSR doesn't contain the expected set of Subject Alternative Names."),
    }
)
@off_the_loop
async def route_public_api_redeem_client_side(
        data: RedeemWithCSRRequestData,
        session: Session
):
    claims = read_api_redeem_token(session, data.token, "invite-redeem-client-side")
    their_redeem_code_hash = claims["redeem_code_hash"]

    invitation = lock_invitation(session, redeem_code_hash=their_redeem_code_hash, account_id=claims.get("account_id"),
                                 code_confirmed=claims.get("code_confirmed") is True)

    with redeeming(session, invitation):
        if invitation.blueprint.keygen_flow != KeygenFlow.CLIENT_SIDE:
            raise RedeemRequestError("This invitation's key is generated on the server. Enter the code again to "
                                     "start over.")

        provisioner = decrypt_invitation_jwk_provisioner(invitation)

        await check_invitation_names(session, invitation.subject_common_name, invitation.subject_alt_names,
                                     invitation.grants_role)

        # a CSR that doesn't fit is refused (400) and the invitation can be redeemed again
        csr = CSR.from_pem(
            data.csr,
            required_cn=invitation.subject_common_name,
            required_sans=invitation.subject_alt_names,
            required_key_algorithm=invitation.blueprint.key_algorithm
        )
        sign_res = await sign_cert(
            provisioner=provisioner,
            csr_pem=csr.csr_pem_bytes.decode("ascii"),
            cn=invitation.subject_common_name,
            sans=invitation.subject_alt_names,
            not_before=invitation.blueprint.not_before,
            not_after=to_go_duration(invitation.not_after),
            template_data=dict()
        )
        cert: x509.Certificate = sign_res["cert"]
        cert_chain: List[x509.Certificate] = sign_res["chain"]

        if cert.serial_number != cert_chain[0].serial_number:
            raise RuntimeError("Sanity check failed: the certificate chain returned by the CA does not contain "
                               "the leaf certificate on the first position.")

    session.exec(
        update(TinyInvitation)
        .where(TinyInvitation.redeem_code_hash == invitation.redeem_code_hash)
        .values(status=InvitationStatus.ISSUED, serial_no=str(cert.serial_number), keygen_flow=KeygenFlow.CLIENT_SIDE)
    )
    session.commit()
    await indexer.index_issued(str(cert.serial_number))

    return {
        "certChain": "\n".join(cert.public_bytes(Encoding.PEM).strip().decode("ascii") for cert in cert_chain)
    }


class RedeemServerSideResponseData(BaseModel):
    pkcs12B64: str = Field(
        description="The issued PKCS#12, base64-encoded.",
        examples=[PKCS12]
    )


@router.post(
    "/public/api/redeem/server-side",
    response_model=RedeemServerSideResponseData,
    summary="Request a private key and certificate generation on the server, and retrieve the PKCS#12 container.",
    responses={
        200: {"description": "The issued PKCS#12 container with the private key and issued certificate."},
        **_errors("This invitation's key has to be generated by its recipient. Enter the code again to start over."),
    }
)
@off_the_loop
async def route_public_api_redeem_server_side(
        data: RedeemServerSideRequestData,
        session: Session,
):
    claims = read_api_redeem_token(session, data.token, "invite-redeem-server-side")
    their_redeem_code_hash = claims["redeem_code_hash"]
    pkcs12_password = claims["pkcs12_password"]

    res = await do_redeem_code(
        session=session,
        their_redeem_code_hash=their_redeem_code_hash,
        pkcs12_password=pkcs12_password,
        account_id=claims.get("account_id"),
        code_confirmed=claims.get("code_confirmed") is True)

    return {
        "pkcs12B64": res["private"]["pkcs12_b64"],
    }


# --- identity providers and one-time codes; the progress belongs to the browser that has the session cookie ---

_SESSION_ERROR = (403, TinyPKIErrorReason.ENROLLMENT_EXPIRED)


class SelfServiceProvidersResponse(BaseModel):
    providers: list[str] = Field(examples=[["GitHub"]])
    invitations: bool = Field(examples=[True], description="false: invitations are turned off in this installation")


@progress_router.get("/public/api/redeem/providers",
                      summary="Ways to get a certificate: identity providers for those without an invitation, and invitations")
@off_the_loop
def route_public_api_providers(session: Session) -> SelfServiceProvidersResponse:
    enabled = set() if Feature.SELF_SERVICE in DISABLED else enabled_providers(session)
    return SelfServiceProvidersResponse(
        providers=sorted({s.provider for _, s in self_service_blueprints(session) if s.provider in enabled}) if enabled else [],
        invitations=Feature.INVITATIONS not in DISABLED)


@router.get("/public/api/redeem/sign-in", summary="Sign in with an identity provider", status_code=303,
            dependencies=[Depends(needs_any(*SIGN_IN))], response_class=Response, responses=errors(
                _SESSION_ERROR, (404, TinyPKIErrorReason.NO_SUCH_IDENTITY_PROVIDER), (502, TinyPKIErrorReason.SIGN_IN_FAILED)))
@off_the_loop
async def route_public_api_sign_in(
        request: Request,
        provider: Annotated[Optional[str], Query(description="Get a certificate without an invitation, with this "
                                                             "provider. Left out: sign in for the current invitation")] = None,
        choose_account: Annotated[bool, Query(description="Ask the provider to offer other accounts")] = False,
        *, session: Session
):
    """For browsers: redirects to the provider, and afterwards back to the page /access. Errors are shown there too."""
    response = Response(status_code=303)

    if provider is not None:
        check_any_enabled(Feature.SELF_SERVICE)

    if provider is None:
        enrollment = find_enrollment(session, request)

        if not enrollment or enrollment.kind is EnrollmentKind.TEST or not enrollment.provider_name:
            response.headers["Location"] = "/access?sign-in=expired"
            return response

        check_enrollment_enabled(session, enrollment)
    elif provider in {s.provider for _, s in self_service_blueprints(session)}:
        check_provider_enabled(session, provider)
        enrollment = start_enrollment(session, response, EnrollmentKind.SELF_SERVICE, provider_name=provider)
    else:
        raise TinyPKIError(404, TinyPKIErrorReason.NO_SUCH_IDENTITY_PROVIDER)

    try:
        response.headers["Location"] = await begin_sign_in(session, enrollment, choose_account=choose_account)
    except TinyPKIError as e:
        enrollment.error = e.message
        session.add(enrollment)
        session.commit()
        response.headers["Location"] = "/access"

    return response


@router.get("/public/api/redeem/callback", summary="Where identity providers send the browser back to", status_code=303,
            dependencies=[Depends(needs_any(*SIGN_IN))], response_class=Response)
@off_the_loop
async def route_public_api_callback(
        request: Request,
        state: Optional[str] = None, code: Optional[str] = None, error: Optional[str] = None, iss: Optional[str] = None,
        *, session: Session
):
    """The redirect URI to register at identity providers."""
    if (state or "").startswith(TEST_STATE):
        # an administrator's test, whose cookie belongs to the panel. Nobody else is told where the panel is
        if not is_test_under_way(session, state):
            return Response(status_code=303, headers={"Location": "/access?sign-in=expired"})

        return Response(status_code=303, headers={
            "Location": f"{TINYPKI_ADMIN_URL or ''}/api/identity-provider-test/callback?{request.scope['query_string'].decode('latin-1')}"})

    enrollment = find_enrollment(session, request)
    location = "/access?sign-in=expired"

    if enrollment and enrollment.kind is not EnrollmentKind.TEST:
        check_enrollment_enabled(session, enrollment)
        location = "/access"

        try:
            await finish_sign_in(session, enrollment, state=state, code=code, error=error, issuer=iss)
        except TinyPKIError:
            location = "/access?sign-in=expired"

    return Response(status_code=303, headers={"Location": location})


class AccountInfo(BaseModel):
    username: Optional[str] = Field(examples=["janusz"])
    name: Optional[str] = Field(examples=["Janusz Kowalski"])
    email: Optional[str] = Field(examples=["janusz@example.com"])


class OfferOut(BaseModel):
    blueprint: str = Field(examples=["employees"])
    common_name: Optional[str] = Field(examples=[None])
    subject_alt_names: list[str] = Field(examples=[["email:janusz@example.com"]])
    not_after: str = Field(examples=["1y"])
    steps: list[StepOut] = Field(description="What has to be confirmed before this certificate can be issued")
    problem: Optional[str] = Field(examples=[None], description="Why the account can't get it at the moment")


class EnrollmentResponse(BaseModel):
    active: bool = Field(examples=[True], description="false: there's nothing under way, and nothing else is set")
    kind: Optional[Literal["INVITATION", "SELF_SERVICE"]] = Field(default=None, examples=["SELF_SERVICE"])
    provider: Optional[str] = Field(default=None, examples=["GitHub"])
    account: Optional[AccountInfo] = Field(default=None, description="Who signed in")
    error: Optional[str] = Field(default=None, examples=[None], description="Why the last sign-in failed")
    steps: list[StepOut] = Field(default=[], description="INVITATION: what is still missing")
    offers: list[OfferOut] = Field(default=[], description="SELF_SERVICE: the certificates that the account can get")


@progress_router.get("/public/api/redeem/session", summary="Progress of this browser towards a certificate")
@off_the_loop
def route_public_api_session(request: Request, session: Session) -> EnrollmentResponse:
    enrollment = find_enrollment(session, request)

    if not enrollment or enrollment.kind is EnrollmentKind.TEST:
        return EnrollmentResponse(active=False)

    try:
        check_enrollment_enabled(session, enrollment)
    except TinyPKIError:
        # turned off in the meantime
        return EnrollmentResponse(active=False)

    profile = enrollment_profile(enrollment)
    out = EnrollmentResponse(
        active=True, kind=enrollment.kind.value, provider=enrollment.provider_name, error=enrollment.error,
        account=AccountInfo(username=profile.username, name=profile.name, email=profile.email) if profile else None)

    if enrollment.kind is EnrollmentKind.INVITATION:
        try:
            out.steps = _steps_out(invitation_steps(enrollment, enrollment_invitation(session, enrollment)))
        except TinyPKIError:
            # redeemed, deleted or expired in the meantime
            return EnrollmentResponse(active=False)
    elif profile:
        try:
            out.offers = [OfferOut(blueprint=o.blueprint.name, common_name=o.common_name,
                                   subject_alt_names=list(o.subject_alt_names), not_after=o.blueprint.not_after,
                                   steps=_steps_out(o.steps), problem=o.problem)
                          for o in self_service_offers(session, enrollment)]
        except TinyPKIError as e:
            out.error = e.message

    return out


@progress_router.delete("/public/api/redeem/session", summary="Start over", status_code=204)
@off_the_loop
def route_public_api_end_session(request: Request, response: Response, session: Session):
    """Forgets the progress. Doesn't sign out of the identity provider."""
    end_enrollment(session, request, response)


class SendCodeRequest(BaseModel):
    step: str = Field(examples=["0f2b6a51c3de9a47"], description="The step's id")


class VerifyCodeRequest(SendCodeRequest):
    code: str = Field(pattern=r"^[0-9]{6}$", examples=["493027"])


@router.post("/public/api/redeem/send-code", status_code=204, summary="Send a one-time code by e-mail or SMS",
             responses=errors(_SESSION_ERROR, (400, TinyPKIErrorReason.CHANNEL_NOT_CONFIGURED),
                              (404, TinyPKIErrorReason.OBJECT_NOT_FOUND), (429, TinyPKIErrorReason.CODE_TOO_SOON),
                              (429, TinyPKIErrorReason.CODE_LIMIT), (502, TinyPKIErrorReason.MESSAGE_NOT_SENT)))
@off_the_loop
async def route_public_api_send_code(data: SendCodeRequest, request: Request, session: Session):
    """The code works for 10 minutes. One can be sent per minute and 10 per day to one address."""
    enrollment = get_enrollment(session, request, EnrollmentKind.INVITATION, EnrollmentKind.SELF_SERVICE)
    await send_verification_code(session, enrollment, data.step)


@router.post("/public/api/redeem/verify-code", status_code=204, summary="Confirm an e-mail address or a phone number",
             responses=errors(_SESSION_ERROR, (400, TinyPKIErrorReason.CODE_WRONG), (400, TinyPKIErrorReason.CODE_EXPIRED),
                              (403, TinyPKIErrorReason.TOO_MANY_WRONG_CODES), (403, TinyPKIErrorReason.ACCOUNT_BLOCKED),
                              (404, TinyPKIErrorReason.OBJECT_NOT_FOUND)))
@off_the_loop
def route_public_api_verify_code(data: VerifyCodeRequest, request: Request, session: Session):
    """
    After 5 wrong attempts at one code, a new one has to be sent. An invitation can't be used any more after 5 wrong codes
    altogether, whichever codes they were entered for. Without an invitation, the account that signed in is blocked instead.
    """
    enrollment = get_enrollment(session, request, EnrollmentKind.INVITATION, EnrollmentKind.SELF_SERVICE)
    check_verification_code(session, enrollment, data.step, data.code)


class StartRequest(BaseModel):
    blueprint: Optional[str] = Field(default=None, examples=["employees"], description="SELF_SERVICE: one of the offers")


@router.post("/public/api/redeem/start", summary="Begin the certificate retrieval after all steps", responses=errors(
    (400, TinyPKIErrorReason.CERTIFICATE_LIMIT), (403, TinyPKIErrorReason.STEPS_MISSING),
    (403, TinyPKIErrorReason.NOT_ELIGIBLE), (403, TinyPKIErrorReason.ACCOUNT_BLOCKED), _SESSION_ERROR,
    (409, TinyPKIErrorReason.NAME_TAKEN)))
@off_the_loop
async def route_public_api_start(data: StartRequest, request: Request,
                                 session: Session) -> RedeemInitResponseData:
    """The response is the same as the one of /public/api/redeem/init for an invitation that needs only its code."""
    enrollment = get_enrollment(session, request, EnrollmentKind.INVITATION, EnrollmentKind.SELF_SERVICE)

    if enrollment.kind is EnrollmentKind.INVITATION:
        invitation, account_id = complete_invitation(session, enrollment)
        return _begin_redeeming(invitation, account_id, is_code_confirmed(enrollment, invitation))

    invitation = await complete_self_service(session, enrollment, data.blueprint or "")
    return _begin_redeeming(invitation, invitation.account_id, is_code_confirmed(enrollment, invitation))
