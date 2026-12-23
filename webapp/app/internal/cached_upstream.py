import datetime
import time

import httpx
import structlog
from pydantic import BaseModel

from .exc import TinyPKIError, TinyPKIErrorReason
from .util import cached_for
from ..config import LOG_NAME, STEPCA_URL, PUBLIC_PROXY_CACHE_INTERVAL
from ..stepapi.ca_fingerprint import get_step_ca_verify

logger = structlog.stdlib.get_logger(LOG_NAME)

# How long (in seconds) a failure is answered from memory. These endpoints need no authentication, so without it
# every request would reach Step CA while it fails; short enough not to hide from an administrator that it works again.
FAILURE_CACHE_SECONDS = 5

# by path: (until, error)
_failures: dict[str, tuple[float, TinyPKIError]] = {}


class CachedUpstreamResponse(BaseModel):
    time_generated: datetime.datetime
    status_code: int
    type: str
    body: bytes


@cached_for(PUBLIC_PROXY_CACHE_INTERVAL)
async def _fetch(path: str) -> CachedUpstreamResponse:
    async with httpx.AsyncClient(verify=await get_step_ca_verify()) as client:
        req = client.build_request("GET", STEPCA_URL + path)
        res = await client.send(req, stream=True)
        res.raise_for_status()
        content = await res.aread()
        await res.aclose()
        return CachedUpstreamResponse(
            time_generated=datetime.datetime.now(datetime.timezone.utc),
            status_code=res.status_code,
            type=res.headers.get("content-type") or "application/octet-stream",
            body=content
        )


async def cached_upstream_request(path: str) -> CachedUpstreamResponse:
    """A public endpoint of Step CA; `path` is one of a few fixed values, never taken from a request."""
    failure = _failures.get(path)

    if failure and time.monotonic() < failure[0]:
        raise failure[1]

    try:
        response = await _fetch(path)
    except Exception as e:  # noqa
        if isinstance(e, httpx.HTTPStatusError):
            reason = f"Step CA answered HTTP {e.response.status_code}"
        else:
            reason = f"unable to reach Step CA ({e.__class__.__name__})"

        logger.warning("Request to Step CA failed", path=path, error=f"{e.__class__.__name__}: {e}",
                       cached_for=FAILURE_CACHE_SECONDS)
        error = TinyPKIError(502, TinyPKIErrorReason.STEPCA_ERROR, f"{path}: {reason}.",
                             headers={"Retry-After": str(FAILURE_CACHE_SECONDS)})
        _failures[path] = (time.monotonic() + FAILURE_CACHE_SECONDS, error)
        raise error

    _failures.pop(path, None)
    return response
