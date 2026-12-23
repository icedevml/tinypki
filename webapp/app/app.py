import base64
import asyncio
from contextlib import asynccontextmanager, suppress
from urllib.parse import unquote

from asgi_correlation_id import CorrelationIdMiddleware
from cryptography.hazmat.primitives._serialization import Encoding
from cryptography.x509 import load_pem_x509_certificate
from fastapi import FastAPI, Request
from starlette.responses import JSONResponse

from .middleware import StructLogMiddleware, app_logger
from .custom_logger import setup_logging
from .config import PROXY_AUTH_TOKEN, LOG_JSON_FORMAT, LOG_LEVEL
from .config import UNSAFE_OVERRIDE_CLIENT_CN, TINYPKI_CA_BUNDLE_DIR
from .indexer import indexer
from .internal.client_auth import authenticate_client_cert
from .internal.cross_site import is_cross_site
from .internal.server_cert import keep_server_cert, local_hostname, try_ensure_server_cert
from .stepapi.ca_fingerprint import write_ca_bundle
from .internal.exc import TinyPKIError, TinyPKIErrorReason
from .routers import public_api_proxy, public_api_redeem, api_x509, api_blueprints, api_invitations, api_admins, \
    api_provisioners, api_session, api_step_ca


setup_logging(json_logs=LOG_JSON_FORMAT, log_level=LOG_LEVEL)


@asynccontextmanager
async def app_lifespan(_app: FastAPI):
    if TINYPKI_CA_BUNDLE_DIR:
        for attempt in range(10):
            try:
                await write_ca_bundle(TINYPKI_CA_BUNDLE_DIR)
                app_logger.info("Wrote Step CA certificates for the reverse proxy", directory=TINYPKI_CA_BUNDLE_DIR)
                break
            except Exception as e:  # noqa
                app_logger.warning("Unable to write Step CA certificates, retrying", error=f"{e.__class__.__name__}: {e}")
                await asyncio.sleep(3)

    tasks = [asyncio.create_task(indexer.run_forever())]

    if TINYPKI_CA_BUNDLE_DIR and (hostname := local_hostname()):
        # before the application is ready, so that the reverse proxy starts with a certificate for this hostname
        await try_ensure_server_cert(TINYPKI_CA_BUNDLE_DIR, hostname)
        tasks.append(asyncio.create_task(keep_server_cert(TINYPKI_CA_BUNDLE_DIR, hostname)))

    yield

    for task in tasks:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task

    # after app
    def close_psycopg():
        import gc
        import psycopg_pool
        [obj.close() for obj in gc.get_objects() if isinstance(obj, psycopg_pool.ConnectionPool)]

    close_psycopg()


app = FastAPI(
    title="TinyPKI",
    description="Live index of all X.509 Certificates in Step CA queryable via API, easy human onboarding with in-browser CSR generation.",
    version="0.2.0",
    docs_url="/public/docs",
    lifespan=app_lifespan,
)
app.add_middleware(StructLogMiddleware)
app.add_middleware(CorrelationIdMiddleware)


@app.exception_handler(TinyPKIError)
async def tinypkierror_exception_handler(_request: Request, exc: TinyPKIError):
    return exc.to_response()


def decode_forwarded_client_cert(x_client_cert: str | None) -> bytes | None:
    if not x_client_cert or not x_client_cert.strip():
        # empty or all-whitespace character
        return None

    if x_client_cert == "{http.request.tls.client.certificate_der_base64}":
        # placeholder leftover from Caddy, indicates that there was no client certificate presented
        return None

    try:
        if '%' in x_client_cert:
            # URL Encoded PEM format (nginx)
            return load_pem_x509_certificate(unquote(x_client_cert).encode('ascii')).public_bytes(Encoding.DER)

        # Base64 DER encoded (Caddy)
        return base64.b64decode(x_client_cert)
    except ValueError:
        raise TinyPKIError(401, TinyPKIErrorReason.CLIENT_CERT_INVALID)


@app.middleware("http")
async def check_client_cert(request: Request, call_next):
    request.state.is_debug = False
    request.state.auth_client_cert = None

    if request.url.path.startswith("/public/"):
        return await call_next(request)

    try:
        if UNSAFE_OVERRIDE_CLIENT_CN:
            request.state.is_debug = True
            cn = UNSAFE_OVERRIDE_CLIENT_CN.get("Common Name")
            request.state.auth_client_cert = {"identity": cn, "Common Name": cn, "serial_no": None}
        else:
            if not PROXY_AUTH_TOKEN or len(PROXY_AUTH_TOKEN) < 16:
                raise RuntimeError("PROXY_AUTH_TOKEN must be set and must be at least 16 characters long.")
            elif PROXY_AUTH_TOKEN != request.headers.get("x-proxy-auth"):
                raise RuntimeError("Incorrect X-Proxy-Auth provided.")

            cert_der = decode_forwarded_client_cert(request.headers.get("x-client-cert"))

            if not cert_der:
                raise TinyPKIError(401, TinyPKIErrorReason.AUTH_NO_CLIENT_CERT)

            request.state.auth_client_cert = (await authenticate_client_cert(cert_der)).as_state()
    except TinyPKIError as e:
        app_logger.info("Client certificate rejected", reason=e.reason.name)

        return e.to_response()

    app_logger.info("Client authenticated", client=request.state.auth_client_cert)

    if is_cross_site(request):
        app_logger.warning("Cross-site request refused", origin=request.headers.get("origin"))
        return TinyPKIError(403, TinyPKIErrorReason.CROSS_SITE_REQUEST).to_response()

    return await call_next(request)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    headers = {
        "Cross-Origin-Opener-Policy": "same-origin",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "X-XSS-Protection": "1; mode=block",
    }

    response = await call_next(request)
    response.headers.update(headers)
    return response


@app.get("/public/healthz", summary="Health check")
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
app.include_router(public_api_proxy.router)
app.include_router(public_api_redeem.router)

# API for authenticated users
app.include_router(api_x509.router)
app.include_router(api_blueprints.router)
app.include_router(api_invitations.router)
app.include_router(api_admins.router)
app.include_router(api_provisioners.router)
app.include_router(api_session.router)
app.include_router(api_step_ca.router)
