"""
What a reverse proxy tells TinyPKI about a request, in one header:

    X-TinyPKI-Proxy: <proxy token> <client certificate>

The certificate is the one the proxy verified during the TLS handshake: Base64 DER (Caddy) or URL-encoded PEM (nginx);
it's left out when the client presented none. Because the token and the certificate travel together, a certificate
is never read from a header that the proxy forwarded from the client, and a proxy that sets the token sets (and
thereby replaces) the certificate too.

Two of them have a token. The panel's reverse proxy is only reachable by administrators and operators. For the extranet it's
the DMZ (dmz/), a program that the reverse proxies facing the Internet send their requests to. Certificates aren't secret:
somebody who took it over could send an administrator's. That's why requests with its token only get to what the extranet
needs (access.py), whatever certificate comes with them.
"""
import base64
import enum
import hmac
from typing import Optional
from urllib.parse import unquote

from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509 import load_pem_x509_certificate
from fastapi import Request

from .exc import TinyPKIError, TinyPKIErrorReason
from ..config import DMZ_AUTH_TOKEN, PROXY_AUTH_TOKEN

PROXY_HEADER = "x-tinypki-proxy"

# what Caddy leaves in place of a certificate that wasn't presented, in some versions
_CADDY_PLACEHOLDER = "{http.request.tls.client.certificate_der_base64}"


class Proxy(enum.Enum):
    PANEL = PROXY_AUTH_TOKEN
    EXTRANET = DMZ_AUTH_TOKEN


def _split(request: Request) -> tuple[Optional[Proxy], str]:
    """Whose token it is, None if nobody's, and the part of the header after it."""
    token, _, rest = request.headers.get(PROXY_HEADER, "").strip().partition(" ")
    # both are always compared, in constant time
    matching = [p for p in Proxy if hmac.compare_digest(token.encode("utf-8"), p.value.encode("utf-8"))]
    return (matching[0], rest.strip()) if matching else (None, "")


def sending_proxy(request: Request) -> Optional[Proxy]:
    """The reverse proxy that the request came through, if any."""
    return _split(request)[0]


def forwarded_client_cert(request: Request) -> Optional[bytes]:
    """
    DER of the client certificate verified by a reverse proxy, None if the client presented none.
    Refuses requests that don't come from one.
    """
    proxy, value = _split(request)

    if not proxy:
        raise TinyPKIError(401, TinyPKIErrorReason.PROXY_AUTH_INVALID)

    if not value or value == _CADDY_PLACEHOLDER:
        return None

    try:
        if "%" in value:
            return load_pem_x509_certificate(unquote(value).encode("ascii")).public_bytes(Encoding.DER)

        return base64.b64decode(value, validate=True)
    except ValueError:
        raise TinyPKIError(401, TinyPKIErrorReason.CLIENT_CERT_INVALID)


def client_address(request: Request) -> str:
    """
    Address of the client, for rate limits and logs. The proxy's X-Forwarded-For is only believed together with its
    token; its last entry is the one the proxy itself added.
    """
    if sending_proxy(request):
        forwarded = request.headers.get("x-forwarded-for", "").rpartition(",")[2].strip()

        if forwarded:
            return forwarded

    return request.client.host if request.client else "unknown"
