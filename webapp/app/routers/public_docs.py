"""
Interactive API documentation (Swagger UI) at /public/docs.

Everything is served from the image: Swagger UI's files are copied into app/docs_assets when the image is built
(see the Dockerfile), nothing is loaded from other hosts. TinyPKI often runs without access to the Internet, and
a script from another host would run with the administrator's client certificate.
"""
import os

from fastapi import FastAPI
from starlette.responses import HTMLResponse, PlainTextResponse
from starlette.staticfiles import StaticFiles

ASSETS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs_assets")
ASSETS = ("swagger-ui.css", "swagger-ui-bundle.js", "init.js")

CSP = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "font-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")

PAGE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TinyPKI API</title>
<link rel="icon" type="image/svg+xml" href="/favicon.svg">
<link rel="stylesheet" href="/public/docs/assets/swagger-ui.css">
</head>
<body>
<div id="swagger-ui"></div>
<script src="/public/docs/assets/swagger-ui-bundle.js"></script>
<script src="/public/docs/assets/init.js"></script>
</body>
</html>
"""


def _docs():
    missing = [name for name in ASSETS if not os.path.isfile(os.path.join(ASSETS_DIR, name))]

    if missing:
        return PlainTextResponse(
            f"Swagger UI isn't installed ({', '.join(missing)} missing in app/docs_assets). The official image "
            f"contains it; see docs/local-development.md.\n", status_code=404)

    return HTMLResponse(PAGE, headers={"Content-Security-Policy": CSP})


def install(app: FastAPI) -> None:
    app.add_api_route("/public/docs", _docs, include_in_schema=False)
    app.mount("/public/docs/assets", StaticFiles(directory=ASSETS_DIR, check_dir=False), name="docs-assets")
