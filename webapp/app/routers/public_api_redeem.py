import json
from typing import List, Optional

from cryptography import x509
from cryptography.hazmat.primitives._serialization import Encoding
from fastapi import APIRouter, Depends, HTTPException
from jwcrypto import jwt
from jwcrypto.common import JWException
from pydantic import BaseModel, Field
from sqlalchemy import update
from sqlmodel import Session

from ..config import TINYPKI_REDEEM_RATE_LIMIT
from ..dbmodels.tinypki import TinyInvitation, KeygenFlow, InvitationStatus
from ..dependencies import get_session
from ..indexer import indexer
from ..internal.api_examples import (CERT_PEM, CSR_PEM, INTERMEDIATE_PEM, PKCS12, REDEEM_CODE, REDEEM_TOKEN,
                                     detail_errors, errors)
from ..internal.atrest_key import create_atrest_jwk
from ..internal.duration import to_go_duration
from ..internal.exc import RedeemRequestError, TinyPKIErrorReason
from ..internal.invitation_logic import check_invitation_names
from ..internal.key_spec import KeySpec
from ..internal.rate_limit import RateLimit
from ..internal.redeem_helpers import make_pkcs12_password
from ..internal.redeem_logic import lock_invitation, decrypt_invitation_jwk_provisioner, \
    create_api_redeem_token, find_invitation, do_redeem_code, redeeming
from ..middleware import app_logger
from ..stepapi.sign import sign_cert, CSR

# every step of redeeming; the codes are too long to guess, the limit keeps the load of trying down
router = APIRouter(dependencies=[Depends(RateLimit(TINYPKI_REDEEM_RATE_LIMIT))],
                   responses=errors((403, TinyPKIErrorReason.REDEEM_CODE_EXPIRED), (429, TinyPKIErrorReason.RATE_LIMITED)))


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


class RedeemInitResponseData(BaseModel):
    requirements: RedeemInitRequirements = Field()
    pkcs12_password: Optional[str] = Field(
        default=None,
        examples=[None, "wy3xcz97pdvp4k7m"],
        description="For SERVER_SIDE: what the PKCS#12 file will be encrypted with"
    )
    token: str = Field(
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
    responses={
        200: {"description": "Certificate retrieval process details"}
    }
)
async def route_public_api_redeem_init(
        data: RedeemInitRequestData,
        session: Session = Depends(get_session)
):
    invitation = find_invitation(session, data.redeem_code)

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
        token = create_api_redeem_token(invitation, "invite-redeem-server-side", pkcs12_password)

        out.update({
            "pkcs12_password": pkcs12_password,
            "token": token
        })
        return RedeemInitResponseData(**out)
    elif invitation.blueprint.keygen_flow == KeygenFlow.CLIENT_SIDE:
        token = create_api_redeem_token(invitation, "invite-redeem-client-side")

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
async def route_public_api_redeem_client_side(
        data: RedeemWithCSRRequestData,
        session: Session = Depends(get_session)
):
    key = create_atrest_jwk()

    token = jwt.JWT(algs=["A256GCMKW", "A256GCM"], check_claims={"aud": "invite-redeem-client-side"})

    try:
        token.deserialize(data.token, key=key)
    except (JWException, ValueError):  # ValueError: not a token at all
        app_logger.exception("Failed to decode JWT.")
        raise HTTPException(401, "Invalid token.")

    claims = json.loads(token.claims)

    their_redeem_code_hash = claims["redeem_code_hash"]

    invitation = lock_invitation(session, redeem_code_hash=their_redeem_code_hash)

    with redeeming(session, invitation):
        if invitation.blueprint.keygen_flow != KeygenFlow.CLIENT_SIDE:
            raise RedeemRequestError("This invitation's key is generated on the server. Enter the code again to "
                                     "start over.")

        provisioner = decrypt_invitation_jwk_provisioner(invitation)

        await check_invitation_names(session, invitation.subject_common_name, invitation.subject_alt_names,
                                     invitation.grants_admin)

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
async def route_public_api_redeem_server_side(
        data: RedeemServerSideRequestData,
        session: Session = Depends(get_session),
):
    key = create_atrest_jwk()

    token = jwt.JWT(algs=["A256GCMKW", "A256GCM"], check_claims={"aud": "invite-redeem-server-side"})

    try:
        token.deserialize(data.token, key=key)
    except (JWException, ValueError):  # ValueError: not a token at all
        app_logger.exception("Failed to decode JWT.")
        raise HTTPException(401, "Invalid token.")

    claims = json.loads(token.claims)

    their_redeem_code_hash = claims["redeem_code_hash"]
    pkcs12_password = claims["pkcs12_password"]

    res = await do_redeem_code(
        session=session,
        their_redeem_code_hash=their_redeem_code_hash,
        pkcs12_password=pkcs12_password)

    return {
        "pkcs12B64": res["private"]["pkcs12_b64"],
    }
