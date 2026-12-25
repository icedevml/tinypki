"""What the reverse proxy asks about every request to a service behind it. It can't be reached from outside."""
from html import escape
from typing import Optional

from fastapi import APIRouter, Query, Request, Response
from starlette.responses import HTMLResponse

from ..config import TINYPKI_PUBLIC_URL
from ..internal.access import GATEWAY_PATH
from ..internal.exc import TinyPKIError, TinyPKIErrorReason
from ..internal.gateway import AccessRefused, Grant, authorize
from ..internal.proxy import client_address, forwarded_client_cert
from ..middleware import app_logger

router = APIRouter(include_in_schema=False)

_PAGE = """\
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
:root {{ color-scheme: light dark; }}
body {{ margin: 0; min-height: 100vh; display: grid; place-items: center; font: 16px/1.5 system-ui, sans-serif;
        background: light-dark(#f5f5f5, #141414); color: light-dark(#1f1f1f, #e6e6e6); }}
main {{ box-sizing: border-box; max-width: 480px; margin: 16px; padding: 32px; border-radius: 12px;
        background: light-dark(#fff, #1f1f1f); overflow-wrap: anywhere; }}
h1 {{ margin: 0 0 12px; font-size: 22px; }}
p {{ margin: 0 0 16px; }}
p:last-child {{ margin: 0; }}
.note {{ color: light-dark(#595959, #a6a6a6); font-size: 14px; }}
a {{ display: inline-block; padding: 8px 16px; border-radius: 6px; background: #1668dc; color: #fff; text-decoration: none; }}
</style>
</head>
<body><main><h1>{title}</h1>{content}</main></body>
</html>
"""


def _refusal(request: Request, error: TinyPKIError) -> Response:
    headers = {**(error.headers or {}), "Cache-Control": "no-store"}

    if "text/html" not in request.headers.get("accept", ""):
        response = error.to_response()
        response.headers.update(headers)
        return response

    title, content = "You can't use this service", f"<p>{escape(error.message)}</p>"
    link = f'<p><a href="{escape(TINYPKI_PUBLIC_URL)}/access">Get a certificate</a></p>' if TINYPKI_PUBLIC_URL else ""

    if isinstance(error, AccessRefused):
        title = "You don't have access"
        content = (f"<p>Hello <strong>{escape(error.facts.name)}</strong>, your certificate doesn't give access to "
                   f"<strong>{escape(error.service)}</strong>.</p>"
                   '<p class="note">If you think this is a mistake, contact the administrator.</p>')
    elif error.reason is TinyPKIErrorReason.AUTH_NO_CLIENT_CERT:
        title = "A certificate is required"
        content = (f"<p>This service is only for people with a certificate.</p>{link}"
                   '<p class="note">Have you just installed one? Close all windows of the browser and open this page again. '
                   "Browsers remember that no certificate was chosen before.</p>")
    elif error.status_code == 401:
        content += link

    return HTMLResponse(_PAGE.format(title=title, content=content), status_code=error.status_code, headers={
        **headers, "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"})


def _identity_headers(grant: Grant) -> list[tuple[bytes, bytes]]:
    facts = grant.facts
    values = {"Remote-User": facts.name, "Remote-Name": facts.common_name, "Remote-Email": facts.email,
              "Remote-Groups": ",".join(grant.decision.groups)}
    # names may have letters outside of ASCII
    return [(k.lower().encode("ascii"), v.strip().encode("utf-8")) for k, v in values.items() if v and v.strip()]


@router.get(GATEWAY_PATH)
async def route_gateway_authorize(request: Request, hostname: Optional[str] = Query(default=None)) -> Response:
    client = client_address(request)

    try:
        cert_der = forwarded_client_cert(request)

        if not cert_der:
            raise TinyPKIError(401, TinyPKIErrorReason.AUTH_NO_CLIENT_CERT, "A client certificate is required to use this service.")

        grant, is_new = await authorize(hostname or "", cert_der)
    except TinyPKIError as e:
        who = {"identity": e.facts.name, "serial_no": e.facts.serial_no, "trusted_provisioner": e.decision.trusted} \
            if isinstance(e, AccessRefused) else {}
        app_logger.warning("Access to a service refused", hostname=hostname, reason=e.reason.name, client=client, **who)
        return _refusal(request, e)

    if is_new:
        app_logger.info("Access to a service granted", hostname=hostname, client=client, identity=grant.facts.name,
                        serial_no=grant.facts.serial_no, people=grant.decision.people, groups=grant.decision.groups)

    response = Response(status_code=200)

    if grant.send_identity:
        response.raw_headers.extend(_identity_headers(grant))

    return response
