import base64
import asyncio
from contextlib import asynccontextmanager, suppress
from urllib.parse import unquote

from aiocache import cached
from asgi_correlation_id import CorrelationIdMiddleware
from cryptography.hazmat.primitives._serialization import Encoding
from cryptography.x509 import load_pem_x509_certificate
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware
from starlette.responses import JSONResponse, RedirectResponse
from starlette_wtf import CSRFProtectMiddleware

from .middleware import StructLogMiddleware, app_logger
from .custom_logger import setup_logging
from .config import PROXY_AUTH_TOKEN, CLIENT_CERT_REVALIDATE_INTERVAL, LOG_JSON_FORMAT, LOG_LEVEL
from .config import TINYPKI_ALLOW_CERTS, SESSION_MIDDLEWARE_KEY, CSRF_PROTECT_MIDDLEWARE_KEY, \
    UNSAFE_OVERRIDE_CLIENT_CN
from .dependencies import templates
from .indexer import indexer
from .internal.cached_upstream import cached_upstream_request
from .internal.exc import TinyPKIError
from .routers import public_api_proxy, public_api_redeem, api_x509, ui_invitations, ui_provisioners, ui_x509, \
    public_ui_redeem, ui_blueprints, api_blueprints, api_invitations
from .stepapi.client_validator import validate_client_cert


setup_logging(json_logs=LOG_JSON_FORMAT, log_level=LOG_LEVEL)


@asynccontextmanager
async def app_lifespan(_app: FastAPI):
    indexer_task = asyncio.create_task(indexer.run_forever())

    yield

    indexer_task.cancel()
    with suppress(asyncio.CancelledError):
        await indexer_task

    # after app
    def close_psycopg():
        import gc
        import psycopg_pool
        [obj.close() for obj in gc.get_objects() if isinstance(obj, psycopg_pool.ConnectionPool)]

    close_psycopg()


app = FastAPI(
    title="TinyPKI",
    description="Live index of all X.509 Certificates in Step CA queryable via GUI and API, easy human onboarding with in-browser CSR generation.",
    version="0.2.0",
    docs_url="/public/docs",
    lifespan=app_lifespan,
)
app.add_middleware(StructLogMiddleware)
app.add_middleware(CorrelationIdMiddleware)


@app.exception_handler(TinyPKIError)
async def tinypkierror_exception_handler(request: Request, exc: TinyPKIError):
    return exc.serialize(request)


@cached(ttl=CLIENT_CERT_REVALIDATE_INTERVAL)
async def get_forwarded_client_cert(x_client_cert: str):
    app_logger.info('[!] Revalidating forwarded client certificate...')

    if not x_client_cert or not x_client_cert.strip():
        # empty or all-whitespace character
        return None

    if x_client_cert == "{http.request.tls.client.certificate_der_base64}":
        # placeholder leftover from Caddy, indicates that there was no client certificate presented
        return None

    if '%' in x_client_cert:
        # URL Encoded PEM format (nginx)
        cert_b = load_pem_x509_certificate(unquote(x_client_cert).encode('ascii')).public_bytes(Encoding.DER)
    else:
        # Base64 DER encoded (Caddy)
        cert_b = base64.b64decode(x_client_cert)

    cached_crl = await cached_upstream_request("/1.0/crl")
    return await validate_client_cert(cert_b, cached_crl.body)


@app.middleware("http")
async def annotate_request_state(request: Request, call_next):
    request.state.render_html_exceptions = True
    request.state.display_admin_ui = False

    if not request.url.path.startswith("/public/") and request.state.auth_client_cert:
        request.state.display_admin_ui = True

    if request.url.path.startswith("/public/api/"):
        request.state.render_html_exceptions = False
    elif request.url.path.startswith("/api/"):
        request.state.render_html_exceptions = False

    return await call_next(request)


@app.middleware("http")
async def check_client_cert(request: Request, call_next):
    request.state.is_debug = False
    request.state.auth_client_cert = None

    if request.url.path.startswith("/public/") or request.url.path == "/code":
        return await call_next(request)

    allowed = False
    cert_error = None

    if not UNSAFE_OVERRIDE_CLIENT_CN:
        proxy_auth = request.headers.get("x-proxy-auth")
        client_cert = request.headers.get("x-client-cert")

        if not PROXY_AUTH_TOKEN or len(PROXY_AUTH_TOKEN) < 16:
            raise RuntimeError("PROXY_AUTH_TOKEN must be set and must be at least 16 characters long.")
        elif PROXY_AUTH_TOKEN != proxy_auth:
            raise RuntimeError("Incorrect X-Proxy-Auth provided.")

        request.state.is_debug = False
        try:
            request.state.auth_client_cert = await get_forwarded_client_cert(client_cert)
        except TinyPKIError as e:
            cert_error = e
    else:
        request.state.is_debug = True
        request.state.auth_client_cert = dict(UNSAFE_OVERRIDE_CLIENT_CN)

    app_logger.info("Client cert", client_cert=request.state.auth_client_cert)

    if request.state.auth_client_cert:
        cn = request.state.auth_client_cert.get("Common Name")

        if cn and cn in TINYPKI_ALLOW_CERTS:
            allowed = True

    if not allowed:
        if cert_error:
            error_code = cert_error.reason.name
            error_msg = cert_error.message
        elif request.state.auth_client_cert and request.state.auth_client_cert.get("Common Name"):
            error_code = "AUTH_CLIENT_CERT_NOT_ALLOWED"
            error_msg = (f"The user CN={request.state.auth_client_cert["Common Name"]} is not allowed to use TinyPKI. "
                         f"Check if the user is allowlisted in TINYPKI_ALLOW_CERTS environment variable.")
        else:
            error_code = "AUTH_NO_CLIENT_CERT"
            error_msg = "Client certificate is required to use TinyPKI, although no certificate was presented."

        if request.url.path.startswith("/api/"):
            return JSONResponse({"error": {"code": error_code, "message": error_msg}}, status_code=401)
        else:
            return templates.TemplateResponse(
                "error.html",
                {
                    "request": request,
                    "message": error_msg
                },
                status_code=401
            )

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


templates.env.globals["index_status"] = indexer.status_view

app.mount("/public/static", StaticFiles(directory="app/static"), name="static")


@app.get("/", response_class=HTMLResponse, include_in_schema=False)
async def route_main():
    return RedirectResponse("/ui/x509/certificates")


@app.get("/ui", response_class=HTMLResponse, include_in_schema=False)
def route_ui():
    return RedirectResponse("/ui/x509/certificates")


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


# shorthand for /public/ui/redeem
@app.get("/code", response_class=HTMLResponse, include_in_schema=False)
def route_code():
    return RedirectResponse("/public/ui/redeem")


app.add_middleware(SessionMiddleware, secret_key=SESSION_MIDDLEWARE_KEY)
app.add_middleware(CSRFProtectMiddleware, csrf_secret=CSRF_PROTECT_MIDDLEWARE_KEY)

# endpoints starting with /public/ are available without authentication
app.include_router(public_api_proxy.router)
app.include_router(public_api_redeem.router)
app.include_router(public_ui_redeem.router)

# API for authenticated users
app.include_router(api_x509.router)
app.include_router(api_blueprints.router)
app.include_router(api_invitations.router)

# UI for authenticated users
app.include_router(ui_blueprints.router)
app.include_router(ui_invitations.router)
app.include_router(ui_provisioners.router)
app.include_router(ui_x509.router)
