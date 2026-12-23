from typing import Optional

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from ..indexer import indexer

router = APIRouter()


class MeResponse(BaseModel):
    identity: str = Field(examples=["tinyadmin"], description="Administrator identity the client certificate matched")
    common_name: Optional[str] = Field(examples=["tinyadmin"])
    serial_no: Optional[str] = Field(description="Serial number of the client certificate used for this request")
    is_debug: bool = Field(description="Authentication is disabled (UNSAFE_OVERRIDE_CLIENT_CN); never in production")


class IndexStatusResponse(BaseModel):
    state: str = Field(examples=["healthy"])
    stale: bool
    last_success_at: Optional[str]
    last_error: Optional[str]
    source_counts: dict[str, int] = Field(description="Rows in Step CA's tables")
    indexed_counts: dict[str, int] = Field(description="Rows indexed by TinyPKI")
    failed_rows: int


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
