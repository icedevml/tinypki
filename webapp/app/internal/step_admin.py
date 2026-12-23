"""TinyPKI acting as its own Step CA admin (created by bootstrap in managed mode)."""
from datetime import datetime, timezone, timedelta
from typing import Optional

from sqlmodel import Session

from .provisioner_store import load_provisioner
from ..config import TINYPKI_MANAGED_PROVISIONER, TINYPKI_STEP_ADMIN_SUBJECT
from ..dependencies import engine
from ..stepapi.admin import AdminIdentity, StepAdminClient, issue_admin_identity

IDENTITY_VALIDITY = "24h"

_identity: Optional[AdminIdentity] = None


async def issue_own_identity(validity: str = IDENTITY_VALIDITY) -> Optional[AdminIdentity]:
    with Session(engine) as session:
        provisioner = load_provisioner(session, TINYPKI_MANAGED_PROVISIONER)

    if not provisioner:
        return None

    return await issue_admin_identity(provisioner, TINYPKI_STEP_ADMIN_SUBJECT, validity=validity)


async def verify_own_access() -> None:
    """Raises unless TinyPKI can still obtain a new admin certificate and use it."""
    identity = await issue_own_identity()
    await StepAdminClient(identity).get_provisioner(TINYPKI_MANAGED_PROVISIONER)


async def tinypki_admin_client(*, validity: str = IDENTITY_VALIDITY) -> Optional[StepAdminClient]:
    """
    Admin API client authenticated as TinyPKI's own Step CA admin, or None when TinyPKI doesn't manage a
    provisioner (manual mode). The admin certificate is reused while it's valid for at least another hour.
    """
    global _identity

    if _identity and _identity.chain[0].not_valid_after_utc - datetime.now(timezone.utc) > timedelta(hours=1):
        return StepAdminClient(_identity)

    _identity = await issue_own_identity(validity)

    if not _identity:
        return None

    return StepAdminClient(_identity)
