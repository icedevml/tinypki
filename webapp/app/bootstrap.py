"""
Bootstrap: prepare Step CA and TinyPKI so that the panel is usable right away.

Managed mode (Step CA with remote provisioner management enabled) uses a super admin's provisioner
password once, to:
  1. create the JWK provisioner "tinypki" with a template and max certificate duration; its private
     key is generated here and stored only in TinyPKI's database (encrypted at rest),
  2. create a Step CA admin (type ADMIN, not SUPER_ADMIN) bound to that provisioner, so that TinyPKI
     can manage provisioners later with short-lived certificates it issues to itself,
  3. make sure an ACME provisioner exists (used by the reverse proxy for the panel's certificate).
With rotate_admin_key (the bundle, whose Step CA is new), the super admin's provisioner first gets a P-384 key,
encrypted with the same password, instead of the P-256 one that Step CA creates.

Manual mode registers an existing JWK provisioner by name and password instead.

Both modes then create a blueprint for administrators and an invitation for the first panel administrator.
Every step is idempotent: running bootstrap again repairs what's missing and changes nothing else.
"""
import asyncio
import base64
import itertools
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

import httpx
import structlog
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from sqlmodel import Session, select

from .config import (REQUIRE_CODE, STEPCA_URL, TINYPKI_STEP_ADMIN_SUBJECT, TINYPKI_PUBLIC_URL, TINYPKI_MANAGED_PROVISIONER, TINYPKI_CRL_URL,
                     LOG_NAME)
from .dbmodels.tinypki import AdminRole, TinyBlueprint, TinyJWKProvisioner, KeygenFlow, SubjectMode
from .dependencies import engine
from .internal.admins import sign_in_provisioners
from .internal.duration import shorter_duration
from .internal.exc import TinyPKIError, TinyPKIErrorReason
from .internal.features import DISABLED, Feature, check_any_enabled, check_code_required
from .internal.invitation_logic import create_invitation
from .internal.key_spec import DEFAULT_KEY_ALGORITHM
from .internal.messages import email_configured, sms_configured
from .internal.provisioner_store import save_provisioner, load_provisioner
from .internal.settings import get_setting, set_setting, SETTING_BOOTSTRAP
from .internal.step_ca_config import generate_key
from .internal.x509_template import CSR_SUBJECT, crl_idp_urls, render
from .stepapi.admin import StepAdminClient, issue_admin_identity, ADMIN_TYPE_ADMIN
from .stepapi.ca_fingerprint import get_step_ca_root_pem, get_step_ca_verify
from .stepapi.provisioner import encrypt_jwk, get_provisioner_jwk

logger = structlog.stdlib.get_logger(LOG_NAME)

MANAGED_PROVISIONER = TINYPKI_MANAGED_PROVISIONER
DEFAULT_FIRST_ADMIN = "tinyadmin"
ACME_PROVISIONER = "acme"
ADMIN_BLUEPRINT = "admin"
MAX_ADMIN_VALIDITY = "1y"


class BootstrapError(RuntimeError):
    pass


@dataclass
class BootstrapOptions:
    # managed mode: a JWK provisioner whose admin is a Step CA super admin
    admin_provisioner: Optional[str] = None
    admin_subject: str = "step"
    admin_password: Optional[str] = None
    # replace that provisioner's P-256 key, only when bootstrapping for the first time
    rotate_admin_key: bool = False

    # manual mode: an existing JWK provisioner TinyPKI should use
    provisioner: Optional[str] = None
    provisioner_password: Optional[str] = None

    max_duration: str = "17520h"
    first_admin: str = DEFAULT_FIRST_ADMIN
    wait_seconds: float = 120


@dataclass
class BootstrapResult:
    already_done: bool = False
    actions: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    admin_invitation: Optional[dict] = None
    root_fingerprint: Optional[str] = None


def _b64(data: str) -> str:
    return base64.b64encode(data.encode("utf-8")).decode("ascii")


def _claims(max_duration: str) -> dict:
    return {
        "x509": {"enabled": True, "durations": {"default": "24h", "min": "5m", "max": max_duration}},
        "ssh": {"enabled": False},
    }


async def crl_distribution_point(result: BootstrapResult) -> Optional[str]:
    """
    URL to put into certificates as the CRL distribution point: TINYPKI_CRL_URL, but only if Step CA's CRL names
    the same URL as its Issuing Distribution Point. Relying parties (TinyPKI included)
    reject a CRL whose IDP doesn't match the certificate's distribution point.
    """
    if not TINYPKI_CRL_URL:
        return None

    url = TINYPKI_CRL_URL

    async with httpx.AsyncClient(verify=await get_step_ca_verify(), timeout=10) as client:
        res = await client.get(STEPCA_URL + "/1.0/crl")

    if res.status_code != 200:
        result.warnings.append("Step CA doesn't serve a CRL; certificates won't include a CRL distribution point.")
        return None

    idp_urls = crl_idp_urls(res.content)

    if idp_urls and url not in idp_urls:
        result.warnings.append(
            f"Certificates won't include a CRL distribution point: Step CA's CRL names {', '.join(idp_urls)} as its "
            f"Issuing Distribution Point, expected {url}. Set crl.idpURL in Step CA's ca.json "
            f"(STEPCA_CRL_IDP_URL in the bundle) to {url} and run bootstrap again.")
        return None

    return url


async def wait_for_stepca(wait_seconds: float) -> None:
    deadline = asyncio.get_running_loop().time() + wait_seconds
    last_error = None

    while True:
        try:
            async with httpx.AsyncClient(verify=False, timeout=5) as client:
                res = await client.get(STEPCA_URL + "/health")

            if res.status_code == 200 and res.json().get("status") == "ok":
                return

            last_error = f"HTTP {res.status_code}"
        except httpx.HTTPError as e:
            last_error = f"{e.__class__.__name__}: {e}"

        if asyncio.get_running_loop().time() >= deadline:
            raise BootstrapError(f"Step CA at {STEPCA_URL} is not healthy: {last_error}")

        logger.info("Waiting for Step CA...", error=last_error)
        await asyncio.sleep(2)


async def _ensure_managed_provisioner(sa: StepAdminClient, opts: BootstrapOptions, result: BootstrapResult) -> dict:
    with Session(engine) as session:
        stored = load_provisioner(session, MANAGED_PROVISIONER)

    remote = await sa.get_provisioner(MANAGED_PROVISIONER)
    template = {"template": _b64(render(CSR_SUBJECT, crl_url=await crl_distribution_point(result)))}

    if remote and stored and remote.get("details", {}).get("JWK", {}).get("publicKey"):
        remote_key = json.loads(base64.b64decode(remote["details"]["JWK"]["publicKey"]))

        if remote_key.get("kid") == stored["jwk"]["kid"]:
            remote["claims"] = _claims(opts.max_duration)
            remote["x509Template"] = template
            await sa.update_provisioner(MANAGED_PROVISIONER, remote)
            result.actions.append(f"Updated provisioner '{MANAGED_PROVISIONER}' (template, durations)")
            return stored

    if remote:
        # exists in Step CA, but TinyPKI doesn't hold its key (e.g. an earlier bootstrap was interrupted)
        await sa.delete_provisioner(MANAGED_PROVISIONER)
        result.actions.append(f"Deleted provisioner '{MANAGED_PROVISIONER}' whose key TinyPKI didn't hold")

    key = generate_key()
    public = key.export_public(as_dict=True)

    created = await sa.create_provisioner({
        "type": "JWK",
        "name": MANAGED_PROVISIONER,
        # no encryptedPrivateKey: Step CA publishes it, and nobody but TinyPKI needs the key
        "details": {"JWK": {"publicKey": _b64(json.dumps(public))}},
        "claims": _claims(opts.max_duration),
        "x509Template": template,
    })

    provisioner = {
        "id": created.get("id"),
        "type": "JWK",
        "name": MANAGED_PROVISIONER,
        "key": public,
        "jwk": key.export_private(as_dict=True),
    }

    with Session(engine) as session:
        save_provisioner(session, provisioner, make_default=True, replace=True, allows_sign_in=True)

    result.actions.append(f"Created provisioner '{MANAGED_PROVISIONER}' (key stored in TinyPKI only)")
    return provisioner


async def _rotate_admin_key(sa: StepAdminClient, provisioner: dict, opts: BootstrapOptions,
                            result: BootstrapResult) -> bool:
    """
    Step CA always creates its first provisioner with a P-256 key. Nobody has used it yet in a new installation, so
    it's replaced at once. The password stays the same, so nothing changes for Step CLI. Returns whether it was replaced.
    """
    name = opts.admin_provisioner

    if (provisioner["key"].get("kty"), provisioner["key"].get("crv")) != ("EC", "P-256"):
        return False

    with Session(engine) as session:
        if load_provisioner(session, name):
            # TinyPKI's copy of the key would stop working
            return False

    key = generate_key()
    record = await sa.get_provisioner(name)
    record["details"] = {"JWK": {
        "publicKey": _b64(json.dumps(key.export_public(as_dict=True))),
        "encryptedPrivateKey": _b64(encrypt_jwk(key, opts.admin_password)),
    }}
    await sa.update_provisioner(name, record)
    result.actions.append(f"Replaced the P-256 key of provisioner '{name}' with a P-384 one (same password)")
    return True


async def _ensure_acme_provisioner(sa: StepAdminClient, result: BootstrapResult) -> None:
    if await sa.get_provisioner(ACME_PROVISIONER):
        return

    await sa.create_provisioner({
        "type": "ACME",
        "name": ACME_PROVISIONER,
        "details": {"ACME": {}},
        "claims": {"x509": {"enabled": True, "durations": {}}, "ssh": {"enabled": False}},
    })
    result.actions.append(f"Created ACME provisioner '{ACME_PROVISIONER}'")


async def _ensure_step_admin(sa: StepAdminClient, provisioner: dict, result: BootstrapResult) -> None:
    remote = await sa.get_provisioner(MANAGED_PROVISIONER)
    prov_id = remote["id"]

    for adm in await sa.list_admins():
        if adm.get("subject") == TINYPKI_STEP_ADMIN_SUBJECT and \
                (adm.get("provisionerId") or adm.get("provisioner_id")) == prov_id:
            return

    await sa.create_admin(TINYPKI_STEP_ADMIN_SUBJECT, MANAGED_PROVISIONER, ADMIN_TYPE_ADMIN)
    result.actions.append(f"Created Step CA admin '{TINYPKI_STEP_ADMIN_SUBJECT}' (type ADMIN) "
                          f"for provisioner '{MANAGED_PROVISIONER}'")


async def tinypki_admin_client(provisioner: dict) -> StepAdminClient:
    """Admin API client acting as TinyPKI's own Step CA admin."""
    return StepAdminClient(await issue_admin_identity(provisioner, TINYPKI_STEP_ADMIN_SUBJECT))


def _ensure_sign_in(provisioner_name: str, result: BootstrapResult) -> None:
    """Signing in to the panel has to be possible with some provisioner; which ones, is changed in the panel."""
    with Session(engine) as session:
        if sign_in_provisioners(session):
            return

        provisioner = session.get_one(TinyJWKProvisioner, provisioner_name)
        provisioner.allows_sign_in = True
        session.add(provisioner)
        session.commit()

    result.actions.append(f"Allowed signing in to TinyPKI with certificates of provisioner '{provisioner_name}'")


def _create_admin_blueprint(session: Session, provisioner_name: str) -> TinyBlueprint:
    # the name may be taken by a blueprint for something else
    names = set(session.exec(select(TinyBlueprint.name)).all())
    name = ADMIN_BLUEPRINT if ADMIN_BLUEPRINT not in names else next(
        n for n in (f"{ADMIN_BLUEPRINT}-{i}" for i in itertools.count(2)) if n not in names)

    blueprint = TinyBlueprint(
        name=name,
        provisioner_name=provisioner_name,
        not_before="-1m",
        not_after=MAX_ADMIN_VALIDITY,
        invitation_validity="7d",
        key_algorithm=DEFAULT_KEY_ALGORITHM,
        keygen_flow=KeygenFlow.CLIENT_SIDE,
        subject_mode=SubjectMode.DEFAULT,
        grants_role=AdminRole.ADMIN,
    )
    session.add(blueprint)
    session.commit()
    session.refresh(blueprint)
    return blueprint


def _admin_blueprints(session: Session) -> list[TinyBlueprint]:
    return list(session.exec(select(TinyBlueprint).where(TinyBlueprint.grants_role == AdminRole.ADMIN)
                             .order_by(TinyBlueprint.name)).all())


def _ensure_admin_blueprint(provisioner_name: str, result: BootstrapResult) -> None:
    with Session(engine) as session:
        if _admin_blueprints(session):
            return

        allowed = sign_in_provisioners(session)
        blueprint = _create_admin_blueprint(session, provisioner_name if provisioner_name in allowed else allowed[0])
        result.actions.append(f"Created blueprint '{blueprint.name}' for administrators")


async def create_admin_invitation(identity: str, created_by: Optional[str] = None, *, verify_email: Optional[str] = None,
                                  verify_phone: Optional[str] = None) -> dict:
    """Invitation that makes `identity` a panel administrator (CN and DNS SAN = identity)."""
    check_any_enabled(Feature.INVITATIONS)
    check_code_required(email=verify_email, phone=verify_phone, sign_in=None)

    if (verify_email and not email_configured()) or (verify_phone and not sms_configured()):
        raise TinyPKIError(400, TinyPKIErrorReason.CHANNEL_NOT_CONFIGURED)

    with Session(engine) as session:
        blueprints = _admin_blueprints(session)
        allowed = sign_in_provisioners(session)

        if not blueprints and allowed:
            # deleted; this is how access is regained, so it must not depend on it
            blueprints = [_create_admin_blueprint(
                session, MANAGED_PROVISIONER if MANAGED_PROVISIONER in allowed else allowed[0])]

        usable = [b for b in blueprints if b.provisioner_name in allowed]
        blueprint = next((b for b in usable if b.name == ADMIN_BLUEPRINT), usable[0] if usable else None)

        if not blueprint:
            names = {b.provisioner_name for b in blueprints} or set(session.exec(select(TinyJWKProvisioner.name)).all())

            if not names:
                raise BootstrapError("TinyPKI holds no provisioner; run bootstrap first.")

            raise BootstrapError("No blueprint for administrators uses a provisioner that is allowed for signing in to "
                                 "TinyPKI. Allow one with `python -m app.cli allow-sign-in <provisioner>`: "
                                 f"{', '.join(sorted(names))}.")

        invitation, code = await create_invitation(
            session, blueprint, shorter_duration(blueprint.not_after, MAX_ADMIN_VALIDITY), identity, [f"dns:{identity}"],
            created_by=created_by, verify_email=verify_email, verify_phone=verify_phone,
        )

        return {
            "id": invitation.id,
            "common_name": identity,
            "code": code,
            "url": f"{TINYPKI_PUBLIC_URL}/access" if TINYPKI_PUBLIC_URL else "/access",
            "expires_at": invitation.expires_at.isoformat(),
        }


async def _create_first_admin_invitation(first_admin: str, result: BootstrapResult) -> None:
    try:
        result.admin_invitation = await create_admin_invitation(first_admin)
    except TinyPKIError as e:
        raise BootstrapError(f"Unable to invite the first administrator '{first_admin}': {e.message}")
    result.actions.append(f"Created invitation for the first administrator (CN={first_admin})")


async def bootstrap(opts: BootstrapOptions) -> BootstrapResult:
    result = BootstrapResult()
    managed = bool(opts.admin_provisioner)

    if managed == bool(opts.provisioner):
        raise BootstrapError("Specify either an admin provisioner (managed mode) or a provisioner (manual mode).")

    first_admin = opts.first_admin

    await wait_for_stepca(opts.wait_seconds)

    # pins Step CA's root on first use, unless STEPCA_FINGERPRINT is set
    root = x509.load_pem_x509_certificate((await get_step_ca_root_pem()).encode("ascii"))
    result.root_fingerprint = root.fingerprint(hashes.SHA256()).hex()

    state = get_setting(SETTING_BOOTSTRAP) or {}

    if managed:
        superadmin_provisioner = await get_provisioner_jwk(opts.admin_provisioner, password=opts.admin_password)
        superadmin = StepAdminClient(await issue_admin_identity(superadmin_provisioner, opts.admin_subject))

        if (opts.rotate_admin_key and not state.get("completed_at")
                and await _rotate_admin_key(superadmin, superadmin_provisioner, opts, result)):
            # certificates issued with the old key aren't an administrator's any more
            superadmin_provisioner = await get_provisioner_jwk(opts.admin_provisioner, password=opts.admin_password)
            superadmin = StepAdminClient(await issue_admin_identity(superadmin_provisioner, opts.admin_subject))

        provisioner = await _ensure_managed_provisioner(superadmin, opts, result)
        await _ensure_step_admin(superadmin, provisioner, result)
        await _ensure_acme_provisioner(superadmin, result)

        # make sure TinyPKI can act as its own admin from now on
        own = await tinypki_admin_client(provisioner)
        if not await own.get_provisioner(MANAGED_PROVISIONER):
            raise BootstrapError("TinyPKI's own Step CA admin can't read its provisioner.")

        provisioner_name = MANAGED_PROVISIONER
    else:
        provisioner = await get_provisioner_jwk(opts.provisioner, password=opts.provisioner_password)

        with Session(engine) as session:
            save_provisioner(session, provisioner, make_default=True, replace=True)

        provisioner_name = provisioner["name"]
        result.actions.append(f"Registered provisioner '{provisioner_name}'")

    _ensure_sign_in(provisioner_name, result)
    _ensure_admin_blueprint(provisioner_name, result)

    invited = bool(state.get("admin_invitation_created"))

    if not invited and Feature.INVITATIONS in DISABLED:
        result.warnings.append(
            "Nobody was invited to be the first administrator, because TINYPKI_DISABLE_INVITATIONS is set. Unset it, "
            f"restart TinyPKI and run `python -m app.cli admin-link {first_admin}` in the webapp container; it can be "
            "set again once the invitation has been redeemed.")
    elif not invited and REQUIRE_CODE:
        result.warnings.append(
            "Nobody was invited to be the first administrator, because TINYPKI_REQUIRE_CODE is set and there is no address "
            f"to send a code to. Run `python -m app.cli admin-link {first_admin} --email <address>` (or --phone <number>) in "
            "the webapp container.")
    elif not invited:
        await _create_first_admin_invitation(first_admin, result)
        invited = True

    result.already_done = bool(state.get("completed_at"))

    set_setting(SETTING_BOOTSTRAP, {
        "completed_at": state.get("completed_at") or datetime.now(timezone.utc).isoformat(),
        "last_run_at": datetime.now(timezone.utc).isoformat(),
        "mode": "managed" if managed else "manual",
        "provisioner": provisioner_name,
        "admin_invitation_created": invited,
    })
    return result


def is_bootstrapped() -> bool:
    return bool((get_setting(SETTING_BOOTSTRAP) or {}).get("completed_at"))
