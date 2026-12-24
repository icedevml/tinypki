from typing import Optional

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from ..indexer import indexer

router = APIRouter()


class MeResponse(BaseModel):
    identity: str = Field(examples=["tinyadmin"], description="Administrator identity the client certificate matched")
    common_name: Optional[str] = Field(examples=["tinyadmin"])
    serial_no: Optional[str] = Field(examples=["209605517770359823154247719758652479602"],
                                     description="Serial number of the client certificate used for this request")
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


@router.get("/api/me", summary="The authenticated administrator")
def route_api_me(request: Request) -> MeResponse:
    client = request.state.auth_client_cert

    return MeResponse(
        identity=client["identity"],
        common_name=client["Common Name"],
        serial_no=client["serial_no"],
        is_debug=request.state.is_debug,
    )


@router.get("/api/index/status", summary="State of the index of Step CA's database")
def route_api_index_status() -> IndexStatusResponse:
    return IndexStatusResponse(**indexer.status_view())
