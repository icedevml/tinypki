from typing import Optional

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from ..config import REQUIRE_CODE, TINYPKI_LANDING_URL
from ..dbmodels.tinypki import AdminRole
from ..indexer import indexer
from ..internal.access import ME_PATH, operator_access
from ..internal.features import DISABLED, Feature

router = APIRouter()


class MeResponse(BaseModel):
    identity: str = Field(examples=["tinyadmin"], description="The panel user that the client certificate matched, "
                                                                 "or else a name from the certificate")
    common_name: Optional[str] = Field(examples=["tinyadmin"])
    serial_no: Optional[str] = Field(examples=["209605517770359823154247719758652479602"],
                                     description="Serial number of the client certificate used for this request")
    role: Optional[AdminRole] = Field(examples=[AdminRole.ADMIN], description="null: the certificate is valid, but doesn't "
                                                                              "give access to the panel")
    landing_url: Optional[str] = Field(examples=[None], description="TINYPKI_LANDING_URL: where to go without access to "
                                                                    "the panel")
    disabled_features: list[Feature] = Field(
        examples=[[]], description="Turned off with TINYPKI_DISABLE_... for the whole installation; requests that would use "
                                   "them are refused with FEATURE_DISABLED")
    code_required: bool = Field(examples=[False], description="TINYPKI_REQUIRE_CODE: no certificate is issued without a "
                                                              "one-time code sent by e-mail or SMS")
    is_debug: bool = Field(examples=[False], description="Authentication is disabled (UNSAFE_OVERRIDE_CLIENT_CN); never in production")


_COUNTS = {"x509_certs": 128, "x509_certs_data": 126, "revoked_x509_certs": 7}


class IndexStatusResponse(BaseModel):
    state: str = Field(examples=["healthy"], description="starting, waiting_for_stepca, indexing, healthy or error")
    stale: bool = Field(examples=[False], description="The index hasn't been updated recently; nobody can sign in")
    last_success_at: Optional[str] = Field(examples=["2026-02-26T14:44:10.454905+00:00"])
    last_error: Optional[str] = Field(examples=[None])
    source_counts: dict[str, int] = Field(examples=[_COUNTS], description="Rows in Step CA's tables")
    indexed_counts: dict[str, int] = Field(examples=[_COUNTS], description="Rows indexed by TinyPKI")
    failed_rows: int = Field(examples=[0], description="Rows that TinyPKI couldn't read")


@router.get(ME_PATH, summary="The owner of the client certificate")
def route_api_me(request: Request) -> MeResponse:
    """The only endpoint that also answers valid certificates without access to the panel."""
    client = request.state.auth_client_cert

    return MeResponse(
        identity=client["identity"],
        common_name=client["Common Name"],
        serial_no=client["serial_no"],
        role=client["role"],
        landing_url=TINYPKI_LANDING_URL,
        # of no concern to those without access to the panel
        disabled_features=sorted(DISABLED) if client["role"] else [],
        code_required=REQUIRE_CODE and bool(client["role"]),
        is_debug=request.state.is_debug,
    )


@router.get("/api/index/status", summary="State of the index of Step CA's database")
@operator_access
def route_api_index_status() -> IndexStatusResponse:
    return IndexStatusResponse(**indexer.status_view())
