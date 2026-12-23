"""
Names TinyPKI never issues certificates for: TinyPKI's own Step CA admin and the subjects of Step CA's admins.
In managed mode the admin subjects are read from Step CA's admin API, otherwise Step CA's default super
admin subject ("step") is assumed.
"""
import time

import structlog

from .step_admin import tinypki_admin_client
from ..config import TINYPKI_STEP_ADMIN_SUBJECT, LOG_NAME

logger = structlog.stdlib.get_logger(LOG_NAME)

DEFAULT_STEP_SUPER_ADMIN = "step"
CACHE_SECONDS = 300

_cached: tuple[float, frozenset[str]] | None = None


async def _step_admin_subjects() -> set[str]:
    client = await tinypki_admin_client()

    if not client:
        return {DEFAULT_STEP_SUPER_ADMIN}

    return {a["subject"] for a in await client.list_admins() if a.get("subject")}


async def reserved_names() -> frozenset[str]:
    global _cached

    if _cached and time.monotonic() < _cached[0]:
        return _cached[1]

    try:
        subjects = await _step_admin_subjects()
    except Exception as e:  # noqa
        logger.warning("Unable to read Step CA admins, assuming the default super admin",
                       exception_class=e.__class__.__name__, error=str(e))
        subjects = {DEFAULT_STEP_SUPER_ADMIN} | set(_cached[1] if _cached else ())

    names = frozenset(n.lower() for n in subjects | {TINYPKI_STEP_ADMIN_SUBJECT})
    _cached = (time.monotonic() + CACHE_SECONDS, names)
    return names


def forget_reserved_names() -> None:
    """Read Step CA's admins again next time, after TinyPKI has changed them."""
    global _cached
    _cached = None


async def is_reserved(*names: str) -> bool:
    reserved = await reserved_names()
    return any(n and n.lower() in reserved for n in names)
