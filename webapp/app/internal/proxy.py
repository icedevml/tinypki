"""
What the reverse proxy tells TinyPKI about a request, in one header:

    X-TinyPKI-Proxy: <proxy token> <client certificate>

The certificate is the one the proxy verified during the TLS handshake: Base64 DER (Caddy) or URL-encoded PEM (nginx);
it's left out when the client presented none. Because the token and the certificate travel together, a certificate
is never read from a header that the proxy forwarded from the client, and a proxy that sets the token sets (and
thereby replaces) the certificate too.
"""
import base64
import hmac
from typing import Optional
from urllib.parse import unquote

from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509 import load_pem_x509_certificate
from fastapi import Request

from .exc import TinyPKIError, TinyPKIErrorReason
from ..config import PROXY_AUTH_TOKEN

PROXY_HEADER = "x-tinypki-proxy"

# what Caddy leaves in place of a certificate that wasn't presented, in some versions
_CADDY_PLACEHOLDER = "{http.request.tls.client.certificate_der_base64}"


def _split(request: Request) -> Optional[str]:
    """The part of the header after a correct token ("" if there's none); None unless the token is correct."""
    token, _, rest = request.headers.get(PROXY_HEADER, "").strip().partition(" ")

    if not hmac.compare_digest(token.encode("utf-8"), PROXY_AUTH_TOKEN.encode("utf-8")):
        return None

    return rest.strip()


def is_from_proxy(request: Request) -> bool:
    return _split(request) is not None


def forwarded_client_cert(request: Request) -> Optional[bytes]:
    """
    DER of the client certificate verified by the reverse proxy, None if the client presented none.
    Refuses requests that don't come from the reverse proxy.
    """
    value = _split(request)

    if value is None:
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
    if is_from_proxy(request):
        forwarded = request.headers.get("x-forwarded-for", "").rpartition(",")[2].strip()

        if forwarded:
            return forwarded

    return request.client.host if request.client else "unknown"
