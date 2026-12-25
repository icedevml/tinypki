"""
What users of the panel may do. Every endpoint outside of /public/ is for administrators only, unless it is marked with
@operator_access; the check applies to the whole application (see app.py), so new endpoints start out closed.
"""
from fastapi import Request

from .exc import TinyPKIError, TinyPKIErrorReason
from .proxy import Proxy, sending_proxy
from ..dbmodels.tinypki import AdminRole

# the only one for certificates that don't give access to the panel: it tells their owners so
ME_PATH = "/api/me"
# asked by the services' reverse proxy, through the DMZ, about requests to services behind it; checks the client certificate itself
GATEWAY_PATH = "/internal/gateway/authorize"


def is_public_path(request: Request) -> bool:
    # the path as the router sees it; request.url is built from the Host header, which the client controls
    return request.scope["path"].startswith("/public/")


def check_proxy(request: Request) -> None:
    """The DMZ can only use what the extranet consists of, even with an administrator's certificate."""
    path = request.scope["path"]

    if sending_proxy(request) is Proxy.EXTRANET:
        if not (path.startswith("/public/api/") or path in ("/public/healthz", ME_PATH, GATEWAY_PATH)):
            raise TinyPKIError(403, TinyPKIErrorReason.NOT_ON_EXTRANET)
    elif path == GATEWAY_PATH:
        raise TinyPKIError(401, TinyPKIErrorReason.PROXY_AUTH_INVALID)


def operator_access(endpoint):
    """Decorator, below the router's one: operators can use this endpoint too."""
    endpoint.operator_access = True
    return endpoint


def is_operator(request: Request) -> bool:
    return request.state.auth_client_cert["role"] is AdminRole.OPERATOR


async def check_role(request: Request) -> None:
    """
    Dependency of all endpoints. app.py has refused everybody without a role already, except for ME_PATH. It's async, because
    otherwise every request, the gateway's too, would wait for one of the threads that the endpoints run in.
    """
    if is_public_path(request) or request.scope["path"] in (ME_PATH, GATEWAY_PATH):
        return

    role = request.state.auth_client_cert["role"]

    if role is AdminRole.ADMIN:
        return

    if role is AdminRole.OPERATOR and getattr(request.scope.get("endpoint"), "operator_access", False):
        return

    raise TinyPKIError(403, TinyPKIErrorReason.ADMIN_ROLE_REQUIRED)
