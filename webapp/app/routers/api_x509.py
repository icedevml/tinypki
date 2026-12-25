import math
import traceback
from datetime import datetime
from enum import Enum
from typing import Literal, Optional, List

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding
from fastapi import APIRouter, Path, Query, Depends, Request
from pydantic import BaseModel, Field
from sqlmodel import Session, select

from ..config import CERTS_PER_PAGE
from ..dbmodels.index import Revocation, Certificate
from ..dependencies import get_session, SessionDep
from ..internal.access import is_operator, operator_access
from ..internal.admins import is_panel_certificate
from ..internal.api_examples import (CERT_PEM, EXPIRES_AT, FINGERPRINT, ISSUED_AT, PROVISIONER_ID, REVOKED_AT, ROOT_PEM,
                                     SERIAL_NO, errors)
from ..internal.cached_upstream import cached_upstream_request
from ..internal.exc import NoCertificateToRevoke, RevokeReqStalledError, TinyPKIError, TinyPKIErrorReason
from ..internal.exc import NoDefaultProvisioner
from ..internal.x509_list_query import common_list_x509_certificates
from ..internal.x509_revoke import common_revoke
from ..internal.x509_text import CertificateDetails, describe_certificate
from ..middleware import app_logger
from ..stepapi.revoke import RevocationReason, CertAlreadyRevokedError

router = APIRouter()


class PaginationInfo(BaseModel):
    page_no: int = Field(examples=[1])
    page_count: int = Field(examples=[1])
    page_size: int = Field(examples=[100])
    cursor: Optional[str] = Field(examples=["2026-02-26T14:44:10.454905"], description="null when nothing was found")


class RevocationOut(BaseModel):
    provisioner_id: str = Field(examples=[PROVISIONER_ID])
    reason_code: int = Field(examples=[1])
    reason: str = Field(examples=["keyCompromise"])
    revoked_at: datetime = Field(examples=[REVOKED_AT])
    expires_at: datetime = Field(examples=[EXPIRES_AT], description="When the certificate expires")
    token_id: str = Field(examples=["6f0c1f4c5d1b4f0e9b8a7c3d2e1f0a9b"], description="Id of the token used for the revocation")
    mtls: bool = Field(examples=[False], description="Requested with the certificate itself")
    acme: bool = Field(examples=[False], description="Requested through ACME")

    model_config = {"from_attributes": True}


class RevokedCertificateOut(RevocationOut):
    serial_no: str = Field(examples=[SERIAL_NO])


class CertificateOut(BaseModel):
    serial_no: str = Field(examples=[SERIAL_NO])
    subject_name: Optional[str] = Field(examples=[""])
    subject_alt_names: Optional[List[str]] = Field(examples=[["email:janusz@example.com"]])
    key_usage: Optional[List[str]] = Field(examples=[["digitalSignature"]])
    ext_key_usage: Optional[List[str]] = Field(examples=[["serverAuth", "clientAuth"]])
    issuer_name: str = Field(examples=["CN=TinyPKI Intermediate CA,O=TinyPKI"])
    fingerprint_sha256: str = Field(examples=[FINGERPRINT])
    time_not_before: datetime = Field(examples=[ISSUED_AT])
    time_not_after: datetime = Field(examples=[EXPIRES_AT])
    cert_pem: str = Field(examples=[CERT_PEM])
    provisioner_id: Optional[str] = Field(examples=[PROVISIONER_ID])
    provisioner_name: Optional[str] = Field(examples=["tinypki"])
    provisioner_type: Optional[str] = Field(examples=["JWK"])
    issuance_data: Optional[dict] = Field(
        examples=[{"provisioner": {"id": PROVISIONER_ID, "name": "tinypki", "type": "JWK"}}],
        description="Data recorded by Step CA when the certificate was issued")
    revocation: Optional[RevocationOut] = Field(examples=[None], description="null when the certificate isn't revoked")

    model_config = {"from_attributes": True}


class CertificateDetailsOut(CertificateOut):
    details: Optional[CertificateDetails] = Field(
        examples=[describe_certificate(x509.load_pem_x509_certificate(CERT_PEM.encode("ascii"))).model_dump()],
        description="Everything else the certificate contains, as in the output of `openssl x509 -text`; null if TinyPKI "
                    "can't read the certificate")


def _describe(cert_pem: str, serial_no: str) -> Optional[CertificateDetails]:
    try:
        return describe_certificate(x509.load_pem_x509_certificate(cert_pem.encode("ascii")))
    except Exception as e:  # noqa: whatever is wrong with the certificate, the rest is worth showing
        app_logger.warning("Unable to describe a certificate", serial_no=serial_no, error=f"{e.__class__.__name__}: {e}")
        return None


class AuthorityOut(BaseModel):
    type: Literal["ROOT", "INTERMEDIATE"] = Field(examples=["ROOT"])
    serial_no: str = Field(description="Decimal")
    subject_name: str
    issuer_name: str
    fingerprint_sha256: str
    time_not_before: datetime
    time_not_after: datetime
    cert_pem: str
    details: Optional[CertificateDetails] = Field(
        description="Everything else the certificate contains; null if TinyPKI can't read it")

    @classmethod
    def of(cls, cert: x509.Certificate, type_: str) -> "AuthorityOut":
        pem = cert.public_bytes(Encoding.PEM).decode("ascii")
        serial_no = str(cert.serial_number)

        return cls(
            type=type_,
            serial_no=serial_no,
            subject_name=cert.subject.rfc4514_string(),
            issuer_name=cert.issuer.rfc4514_string(),
            fingerprint_sha256=cert.fingerprint(hashes.SHA256()).hex(),
            # in UTC without saying so, as everywhere in the API
            time_not_before=cert.not_valid_before_utc.replace(tzinfo=None),
            time_not_after=cert.not_valid_after_utc.replace(tzinfo=None),
            cert_pem=pem,
            details=_describe(pem, serial_no),
        )


class AuthoritiesResponse(BaseModel):
    authorities: list[AuthorityOut] = Field(
        examples=[[AuthorityOut.of(x509.load_pem_x509_certificate(ROOT_PEM.encode("ascii")), "ROOT").model_dump(mode="json")]])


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
        200: {"description": "Paginated list of X.509 certificates that were indexed from the Step CA"},
        # a wrong cursor is reported this way, other parameters as FastAPI's validation errors
        **errors((422, (TinyPKIErrorReason.INVALID_REQUEST, "cursor: expected an ISO date and time."))),
    }
)
@operator_access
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
    responses=errors((404, TinyPKIErrorReason.OBJECT_NOT_FOUND))
)
@operator_access
def route_api_get_x509_certificate(
        serial_no: str = Path(description="Serial number, decimal", examples=[SERIAL_NO]),
        session: Session = Depends(get_session)
) -> CertificateDetailsOut:
    cert = session.get(Certificate, serial_no)

    if not cert:
        raise TinyPKIError(404, TinyPKIErrorReason.OBJECT_NOT_FOUND)

    return CertificateDetailsOut(**CertificateOut.model_validate(cert).model_dump(), details=_describe(cert.cert_pem, serial_no))


@router.get("/api/x509/authorities", summary="Get the certificates of the CA",
            responses=errors((502, TinyPKIErrorReason.STEPCA_ERROR)))
@operator_access
async def route_api_list_x509_authorities() -> AuthoritiesResponse:
    """
    Step CA's root and intermediate certificates. Without signing in, they are available as
    `/public/api/roots.pem` and `/public/api/intermediates.pem`.
    """
    authorities = []

    for type_, path in (("ROOT", "/roots.pem"), ("INTERMEDIATE", "/intermediates.pem")):
        certs = x509.load_pem_x509_certificates((await cached_upstream_request(path)).body)
        authorities += [AuthorityOut.of(cert, type_) for cert in certs]

    return AuthoritiesResponse(authorities=authorities)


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
        description="Serial number of the certificate, decimal",
        examples=[SERIAL_NO]
    )
    reason: RevocationReasonKey = Field(
        description="RFC 5280 revocation reason. Use 'keyCompromise' for private key exposure, "
                    "'cessationOfOperation' for routine decommission.",
        examples=[RevocationReasonKey.keyCompromise]
    )


class RevocationResponseData(BaseModel):
    status: str = Field(examples=["ok"])


@router.post(
    "/api/x509/revoke",
    response_model=RevocationResponseData,
    summary="Revoke an X.509 certificate",
    responses={
        200: {"description": "Certificate successfully revoked"},
        **errors(
            (400, TinyPKIErrorReason.REVOKE_ALREADY_REVOKED),
            (403, TinyPKIErrorReason.PANEL_USER_PROTECTED),
            (404, TinyPKIErrorReason.REVOKE_NO_CERT_FOUND),
            (404, TinyPKIErrorReason.NO_DEFAULT_PROVISIONER),
            (500, TinyPKIErrorReason.REVOKE_REQ_STALLED),
            (500, TinyPKIErrorReason.REVOKE_GENERIC_ERR),
            (502, (TinyPKIErrorReason.STEPCA_ERROR, "Unable to reach Step CA (ConnectError).")),
        ),
    }
)
@operator_access
async def route_api_x509_revoke(
        data: RevocationRequestData,
        request: Request,
        session: Session = Depends(get_session)
):
    """
    Revoke a certificate by serial number. The request will be forwarded to the Step CA, which will
    mark the certificate as revoked. It will start appearing as revoked in the CRL, starting with the next
    re-generation. Operators can't revoke certificates of panel users.
    """
    cert = session.get(Certificate, data.serial_no)

    if cert and is_operator(request) and is_panel_certificate(session, cert):
        raise TinyPKIError(403, TinyPKIErrorReason.PANEL_USER_PROTECTED)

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
def route_api_x509_revoked(session: SessionDep) -> list[RevokedCertificateOut]:
    """
    List all revoked certificates.
    """
    return list(session.exec(select(Revocation)).all())
