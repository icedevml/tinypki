"""
Protection against cross-site request forgery.

Browsers attach the client certificate to every request they make to TinyPKI, including requests triggered by other
websites. State-changing API requests that a browser marks as coming from another origin are therefore refused.
Clients other than browsers don't send these headers and aren't affected.
"""
from urllib.parse import urlsplit

from fastapi import Request

from .proxy import Proxy, sending_proxy
from ..config import TINYPKI_ADMIN_URL, TINYPKI_PUBLIC_URL

_SAFE_METHODS = ("GET", "HEAD", "OPTIONS")


def is_cross_site(request: Request) -> bool:
    if request.method in _SAFE_METHODS:
        return False

    fetch_site = request.headers.get("sec-fetch-site")

    if fetch_site:
        return fetch_site not in ("same-origin", "none")

    # browsers without Fetch Metadata
    origin = request.headers.get("origin")

    if not origin:
        return False

    # the portal and the panel are different sites for each other
    own = TINYPKI_PUBLIC_URL if sending_proxy(request) is Proxy.EXTRANET else TINYPKI_ADMIN_URL
    return origin != own and urlsplit(origin).netloc != request.headers.get("host")
