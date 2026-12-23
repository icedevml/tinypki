import math
import traceback
from datetime import datetime
from enum import Enum
from typing import Optional, List

from fastapi import APIRouter, Query, Depends
from pydantic import BaseModel, Field
from sqlmodel import Session, select

from ..config import CERTS_PER_PAGE
from ..dbmodels.index import Revocation, Certificate
from ..dependencies import get_session, SessionDep
from ..internal.exc import NoCertificateToRevoke, RevokeReqStalledError, TinyPKIError, TinyPKIErrorReason
from ..internal.exc import NoDefaultProvisioner
from ..internal.x509_list_query import common_list_x509_certificates
from ..internal.x509_revoke import common_revoke
from ..stepapi.revoke import RevocationReason, CertAlreadyRevokedError

router = APIRouter()


class PaginationInfo(BaseModel):
    page_no: int = Field(examples=[1])
    page_count: int = Field(examples=[1])
    page_size: int = Field(examples=[100])
    cursor: Optional[str] = Field(examples=["2026-02-26T14:44:10.454905"], description="null when nothing was found")


class RevocationOut(BaseModel):
    provisioner_id: str
    reason_code: int = Field(examples=[1])
    reason: str = Field(examples=["keyCompromise"])
    revoked_at: datetime
    expires_at: datetime
    token_id: str
    mtls: bool
    acme: bool

    model_config = {"from_attributes": True}


class CertificateOut(BaseModel):
    serial_no: str = Field(examples=["126642438540059140742215468660770163299"])
    subject_name: Optional[str] = Field(examples=["CN=janusz@example.com"])
    subject_alt_names: Optional[List[str]] = Field(examples=[["email:janusz@example.com"]])
    key_usage: Optional[List[str]] = Field(examples=[["digitalSignature"]])
    ext_key_usage: Optional[List[str]] = Field(examples=[["serverAuth", "clientAuth"]])
    issuer_name: str = Field(examples=["CN=Smallstep Intermediate CA,O=Smallstep"])
    fingerprint_sha256: str = Field(examples=["e394e938cd6d6ba2a88eb680fafccc364381c143e90e1d7ba2b8ef713d9937a5"])
    time_not_before: datetime = Field(examples=["2026-02-26T14:43:14"])
    time_not_after: datetime = Field(examples=["2026-02-27T14:43:14"])
    cert_pem: str
    provisioner_id: Optional[str]
    provisioner_name: Optional[str] = Field(examples=["tinypki"])
    provisioner_type: Optional[str] = Field(examples=["JWK"])
    issuance_data: Optional[dict] = Field(description="Data recorded by Step CA when the certificate was issued")
    revocation: Optional[RevocationOut] = Field(description="null when the certificate isn't revoked")

    model_config = {"from_attributes": True}


class CertificateListResult(BaseModel):
    count: int = Field(examples=[1])
    data: List[CertificateOut]


class CertificateListResponse(BaseModel):
    pages: PaginationInfo
    result: CertificateListResult


@router.get(
    "/api/x509/certs",
    response_model=CertificateListResponse,
    summary="List indexed X.509 certificates",
    responses={
        200: {"description": "Paginated list of X.509 certificates that were indexed from the Step CA"}
    }
)
def route_api_list_x509_certificates(
        search: Optional[str] = Query(
            None,
            description="Filter query (part of subject, part of subject alternative name, "
                        "full serial number or full sha256 fingerprint)"
        ),
        page_no: int = Query(1, ge=1, description="Page number (indexed from 1)"),
        cursor: Optional[str] = Query(
            None,
            description="ISO date string; only certificates with \"not before\" date on or before this date are returned. "
                        "Pass the value from a previous response to keep pagination stable across requests."),
        session: Session = Depends(get_session)
):
    """
    Return a paginated list of X.509 certificates.

    Results are sorted by the certificate's "not before" date, newest first.

    Use `cursor` to anchor pagination — pass back the `cursor` value from the
    first response on subsequent page requests so new certificates issued in the
    meantime don't shift results.
    """
    cursor, count_certificates, certificates = common_list_x509_certificates(session, search, page_no, cursor)

    return CertificateListResponse(**{
        "pages": PaginationInfo(**{
            "page_no": page_no,
            "page_count": math.ceil(count_certificates / CERTS_PER_PAGE),
            "page_size": CERTS_PER_PAGE,
            "cursor": cursor
        }),
        "result": CertificateListResult(**{
            "count": count_certificates,
            "data": certificates,
        })
    })


@router.get(
    "/api/x509/certs/{serial_no}",
    summary="Get an indexed X.509 certificate",
    responses={404: {"description": "Certificate not found"}}
)
def route_api_get_x509_certificate(serial_no: str, session: Session = Depends(get_session)) -> CertificateOut:
    cert = session.get(Certificate, serial_no)

    if not cert:
        raise TinyPKIError(404, TinyPKIErrorReason.OBJECT_NOT_FOUND)

    return cert


class RevocationReasonKey(str, Enum):
    """RFC 5280 certificate revocation reason codes."""
    unused = "unused"
    keyCompromise = "keyCompromise"
    cACompromise = "cACompromise"
    affiliationChanged = "affiliationChanged"
    superseded = "superseded"
    cessationOfOperation = "cessationOfOperation"
    certificateHold = "certificateHold"
    privilegeWithdrawn = "privilegeWithdrawn"
    aACompromise = "aACompromise"


class RevocationRequestData(BaseModel):
    serial_no: str = Field(
        description="Certificate serial number in colon-separated hex",
        examples=["124455931156400799172400320153368118881"]
    )
    reason: RevocationReasonKey = Field(
        description="RFC 5280 revocation reason. Use 'keyCompromise' for private key exposure, "
                    "'cessationOfOperation' for routine decommission.",
        examples=[RevocationReasonKey.cessationOfOperation]
    )

    model_config = {
        "json_schema_extra": {
            "examples": [
                {"serial_no": "124455931156400799172400320153368118881", "reason": "keyCompromise"},
                {"serial_no": "82779304335531386946508913999602037863", "reason": "cessationOfOperation"},
            ]
        }
    }


class RevocationResponseData(BaseModel):
    status: str = Field(examples=["ok"])


@router.post(
    "/api/x509/revoke",
    response_model=RevocationResponseData,
    summary="Revoke an X.509 certificate",
    responses={
        200: {"description": "Certificate successfully revoked"},
        400: {"description": "Certificate is already revoked"},
        404: {"description": "Certificate not found, or no default provisioner configured"},
        500: {"description": "Generic revocation error, or revocation request stalled"},
        502: {"description": "Step CA is unavailable or refused the revocation"},
    }
)
async def route_api_x509_revoke(
        data: RevocationRequestData,
        session: Session = Depends(get_session)
):
    """
    Revoke a certificate by serial number. The request will be forwarded to the Step CA, which will
    mark the certificate as revoked. It will start appearing as revoked in the CRL, starting with the next
    re-generation.
    """
    try:
        await common_revoke(session, data.serial_no, RevocationReason[data.reason.value])
    except CertAlreadyRevokedError:
        raise TinyPKIError(400, TinyPKIErrorReason.REVOKE_ALREADY_REVOKED)
    except NoDefaultProvisioner:
        raise TinyPKIError(404, TinyPKIErrorReason.NO_DEFAULT_PROVISIONER)
    except NoCertificateToRevoke:
        raise TinyPKIError(404, TinyPKIErrorReason.REVOKE_NO_CERT_FOUND)
    except RevokeReqStalledError:
        raise TinyPKIError(500, TinyPKIErrorReason.REVOKE_REQ_STALLED)
    except TinyPKIError:
        raise
    except RuntimeError:
        traceback.print_exc()
        raise TinyPKIError(500, TinyPKIErrorReason.REVOKE_GENERIC_ERR)

    return RevocationResponseData(status="ok")


@router.get(
    "/api/x509/revoked",
    summary="List all revoked certificates"
)
def route_api_x509_revoked(session: SessionDep):
    """
    List all revoked certificates.
    """
    return session.exec(select(Revocation)).all()
