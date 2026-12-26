import asyncio
from contextlib import asynccontextmanager, suppress

from asgi_correlation_id import CorrelationIdMiddleware
from fastapi import Depends, FastAPI, Request
from pydantic import BaseModel, Field
from starlette.responses import JSONResponse

from .middleware import StructLogMiddleware, app_logger
from .custom_logger import setup_logging
from .config import LOG_JSON_FORMAT, LOG_LEVEL
from .config import UNSAFE_OVERRIDE_CLIENT_CN, TINYPKI_ACME_DIR, TINYPKI_ADMIN_DIR, TINYPKI_GATEWAY_DIR, TINYPKI_PORTAL_DIR
from .dbmodels.tinypki import AdminRole
from .indexer import indexer
from .internal.access import GATEWAY_PATH, ME_PATH, check_proxy, check_role, is_public_path
from .internal.api_examples import AUTH_ERRORS, VALIDATION_ERROR
from .internal.client_auth import authenticate_client_cert
from .internal.cross_site import is_cross_site
from .internal.gateway_config import keep_services_published
from .internal.portal import admission, needs_admission
from .internal.proxy import client_address, forwarded_client_cert
from .internal.server_cert import keep_server_certs, own_certificates, try_ensure_server_cert
from .stepapi.ca_fingerprint import write_ca_bundle
from .internal.exc import TinyPKIError, TinyPKIErrorReason
from .routers import public_api_proxy, public_api_redeem, api_x509, api_blueprints, api_invitations, api_admins, \
    api_accounts, api_identity_providers, api_provisioners, api_services, api_session, api_step_ca, gateway, public_docs
from .version import VERSION


setup_logging(json_logs=LOG_JSON_FORMAT, log_level=LOG_LEVEL)


@asynccontextmanager
async def app_lifespan(_app: FastAPI):
    if directories := [d for d in (TINYPKI_ADMIN_DIR, TINYPKI_PORTAL_DIR, TINYPKI_GATEWAY_DIR, TINYPKI_ACME_DIR) if d]:
        for attempt in range(10):
            try:
                for directory in directories:
                    await write_ca_bundle(directory)

                app_logger.info("Wrote Step CA certificates for the reverse proxies", directories=directories)
                break
            except Exception as e:  # noqa
                app_logger.warning("Unable to write Step CA certificates, retrying", error=f"{e.__class__.__name__}: {e}")
                await asyncio.sleep(3)

    tasks = [asyncio.create_task(indexer.run_forever())]

    if certificates := own_certificates():
        # before the application is ready, so that the reverse proxies start with their certificates
        for directory, hostname in certificates:
            await try_ensure_server_cert(directory, hostname)

        tasks.append(asyncio.create_task(keep_server_certs()))

    if TINYPKI_GATEWAY_DIR:
        tasks.append(asyncio.create_task(keep_services_published()))

    yield

    for task in tasks:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task


app = FastAPI(
    title="TinyPKI",
    description="API of TinyPKI, a self-hosted mTLS gateway with its own certificate authority, based on Step CA: certificates and their "
                "revocation, invitations and self-service, access to published services, and Step CA's configuration.",
    version=VERSION,
    # served by routers/public_docs.py, from files in the image
    docs_url=None,
    redoc_url=None,
    lifespan=app_lifespan,
    dependencies=[Depends(check_role)],
)


@app.exception_handler(TinyPKIError)
async def tinypkierror_exception_handler(_request: Request, exc: TinyPKIError):
    return exc.to_response()


@app.middleware("http")
async def check_client_cert(request: Request, call_next):
    request.state.is_debug = False
    request.state.auth_client_cert = None

    try:
        check_proxy(request)
    except TinyPKIError as e:
        app_logger.warning("Request refused", reason=e.reason.name, path=request.scope["path"], client=client_address(request))
        return e.to_response()

    if not needs_admission(request):
        return await authenticate(request, call_next)

    try:
        with admission.place(client_address(request)):
            return await authenticate(request, call_next)
    except TinyPKIError as e:
        app_logger.warning("Request refused", reason=e.reason.name, path=request.scope["path"], client=client_address(request))
        return e.to_response()


async def authenticate(request: Request, call_next):
    # the gateway asks about collaborators who mostly have no access to the panel
    if is_public_path(request) or request.scope["path"] == GATEWAY_PATH:
        return await call_next(request)

    try:
        if UNSAFE_OVERRIDE_CLIENT_CN:
            request.state.is_debug = True
            cn = UNSAFE_OVERRIDE_CLIENT_CN.get("Common Name")
            role = UNSAFE_OVERRIDE_CLIENT_CN.get("Role", "ADMIN")
            request.state.auth_client_cert = {"identity": cn, "Common Name": cn, "serial_no": None,
                                              "role": AdminRole(role) if role else None}
        else:
            cert_der = forwarded_client_cert(request)

            if not cert_der:
                raise TinyPKIError(401, TinyPKIErrorReason.AUTH_NO_CLIENT_CERT)

            client = await authenticate_client_cert(cert_der)

            if client.refusal and request.scope["path"] != ME_PATH:
                raise client.refusal

            request.state.auth_client_cert = client.as_state()
    except TinyPKIError as e:
        app_logger.warning("Request refused", reason=e.reason.name, client=client_address(request))

        return e.to_response()

    app_logger.info("Client authenticated", client=request.state.auth_client_cert)

    if is_cross_site(request):
        app_logger.warning("Cross-site request refused", origin=request.headers.get("origin"))
        return TinyPKIError(403, TinyPKIErrorReason.CROSS_SITE_REQUEST).to_response()

    return await call_next(request)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.update({
        "Cross-Origin-Opener-Policy": "same-origin",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
    })
    # the API serves data only; the documentation page sets its own policy
    response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
    return response


# Added last, so that they are the outermost ones: requests refused by the middleware above are in the access log
# too, with their request id.
app.add_middleware(StructLogMiddleware)
app.add_middleware(CorrelationIdMiddleware)


class IndexHealth(BaseModel):
    state: str = Field(examples=["healthy"], description="starting, waiting_for_stepca, indexing, healthy or error")
    stale: bool = Field(examples=[False], description="The index hasn't been updated recently")


class HealthResponse(BaseModel):
    status: str = Field(examples=["ok"], description="ok or degraded")
    index: IndexHealth


@app.get("/public/healthz", summary="Health check", response_model=HealthResponse, responses={
    503: {"model": HealthResponse, "description": "The index isn't up to date", "content": {"application/json": {
        "example": {"status": "degraded", "index": {"state": "error", "stale": True}}}}},
})
def route_healthz():
    """
    Liveness of the TinyPKI web application and the state of the certificate index.
    Returns 503 when the index has not been successfully updated recently.
    """
    st = indexer.status_view()
    healthy = st["state"] in ("healthy", "indexing") and not st["stale"]
    return JSONResponse(
        {"status": "ok" if healthy else "degraded", "index": {"state": st["state"], "stale": st["stale"]}},
        status_code=200 if healthy else 503
    )


# endpoints starting with /public/ are available without authentication
public_docs.install(app)
app.include_router(public_api_proxy.router)
app.include_router(public_api_redeem.progress_router)
app.include_router(public_api_redeem.router)

app.include_router(gateway.router)

# API for authenticated users
for module in (api_x509, api_blueprints, api_invitations, api_admins, api_accounts, api_identity_providers,
               api_provisioners, api_services, api_session, api_step_ca):
    app.include_router(module.router, responses=AUTH_ERRORS)


def openapi() -> dict:
    """
    FastAPI's schema, with a realistic example of its validation errors, which it has no parameter for, and a note at the
    endpoints that operators can use.
    """
    if not app.openapi_schema:
        schema = FastAPI.openapi(app)
        schema["components"]["schemas"]["HTTPValidationError"]["examples"] = [VALIDATION_ERROR]

        for route in app.routes:
            if getattr(getattr(route, "endpoint", None), "operator_access", False):
                for method in route.methods:
                    operation = schema["paths"][route.path_format][method.lower()]
                    operation["description"] = "\n\n".join(
                        filter(None, [operation.get("description"), "**Available to operators.**"]))

    return app.openapi_schema


app.openapi = openapi
