"""
Bootstrap: prepare Step CA and TinyPKI so that the panel is usable right away.

Managed mode (Step CA with remote provisioner management enabled) uses a super admin's provisioner
password once, to:
  1. create the JWK provisioner "tinypki" with a template and max certificate duration; its private
     key is generated here and stored only in TinyPKI's database (encrypted at rest),
  2. create a Step CA admin (type ADMIN, not SUPER_ADMIN) bound to that provisioner, so that TinyPKI
     can manage provisioners later with short-lived certificates it issues to itself,
  3. make sure an ACME provisioner exists (used by the reverse proxy for the panel's certificate).

Manual mode registers an existing JWK provisioner by name and password instead.

Both modes then create a default blueprint and an invitation for the first panel administrator.
Every step is idempotent: running bootstrap again repairs what's missing and changes nothing else.
"""
import asyncio
import base64
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional

import httpx
import structlog
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from jwcrypto import jwk
from sqlmodel import Session, select, func

from .config import (TINYPKI_STEP_CA_URL, TINYPKI_STEP_ADMIN_SUBJECT, TINYPKI_PUBLIC_URL, TINYPKI_MANAGED_PROVISIONER,
                     LOG_NAME)
from .dbmodels.tinypki import TinyBlueprint, KeygenFlow, SubjectMode
from .dependencies import engine
from .internal.invitation_logic import create_invitation
from .internal.provisioner_store import save_provisioner, load_provisioner
from .internal.settings import get_setting, set_setting, SETTING_BOOTSTRAP
from .stepapi.admin import StepAdminClient, issue_admin_identity, ADMIN_TYPE_ADMIN
from .stepapi.ca_fingerprint import get_step_ca_root_pem, get_step_ca_verify
from .stepapi.provisioner import get_provisioner_jwk

logger = structlog.stdlib.get_logger(LOG_NAME)

MANAGED_PROVISIONER = TINYPKI_MANAGED_PROVISIONER
DEFAULT_FIRST_ADMIN = "tinyadmin"
ACME_PROVISIONER = "acme"
DEFAULT_BLUEPRINT = "default"


class BootstrapError(RuntimeError):
    pass


@dataclass
class BootstrapOptions:
    # managed mode: a JWK provisioner whose admin is a Step CA super admin
    admin_provisioner: Optional[str] = None
    admin_subject: str = "step"
    admin_password: Optional[str] = None

    # manual mode: an existing JWK provisioner TinyPKI should use
    provisioner: Optional[str] = None
    provisioner_password: Optional[str] = None

    max_duration: str = "17760h"
    first_admin: str = DEFAULT_FIRST_ADMIN
    wait_seconds: float = 120


@dataclass
class BootstrapResult:
    already_done: bool = False
    actions: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    admin_invitation: Optional[dict] = None
    root_fingerprint: Optional[str] = None


def x509_template(crl_url: Optional[str]) -> str:
    """Template for the managed provisioner: subject from the CSR (may be empty), SANs from the token."""
    crl = f',\n\t"crlDistributionPoints": [{json.dumps(crl_url)}]' if crl_url else ""

    return (
        '{\n'
        '\t"subject": {{ toJson .Insecure.CR.Subject }},\n'
        '\t"sans": {{ toJson .SANs }},\n'
        '{{- if typeIs "*rsa.PublicKey" .Insecure.CR.PublicKey }}\n'
        '\t"keyUsage": ["keyEncipherment", "digitalSignature"],\n'
        '{{- else }}\n'
        '\t"keyUsage": ["digitalSignature"],\n'
        '{{- end }}\n'
        f'\t"extKeyUsage": ["serverAuth", "clientAuth"]{crl}\n'
        '}'
    )


def _b64(data: str) -> str:
    return base64.b64encode(data.encode("utf-8")).decode("ascii")


def _claims(max_duration: str) -> dict:
    return {
        "x509": {"enabled": True, "durations": {"default": "24h", "min": "5m", "max": max_duration}},
        "ssh": {"enabled": False},
    }


async def crl_distribution_point(result: BootstrapResult) -> Optional[str]:
    """
    URL to put into certificates as the CRL distribution point: TINYPKI_PUBLIC_URL + /public/api/crl, but only
    if Step CA's CRL names the same URL as its Issuing Distribution Point. Relying parties (TinyPKI included)
    reject a CRL whose IDP doesn't match the certificate's distribution point.
    """
    if not TINYPKI_PUBLIC_URL:
        return None

    url = TINYPKI_PUBLIC_URL + "/public/api/crl"

    async with httpx.AsyncClient(verify=await get_step_ca_verify(), timeout=10) as client:
        res = await client.get(TINYPKI_STEP_CA_URL + "/1.0/crl")

    if res.status_code != 200:
        result.warnings.append("Step CA doesn't serve a CRL; certificates won't include a CRL distribution point.")
        return None

    crl = x509.load_der_x509_crl(res.content)

    try:
        idp = crl.extensions.get_extension_for_class(x509.IssuingDistributionPoint).value
        idp_urls = [n.value for n in (idp.full_name or []) if isinstance(n, x509.UniformResourceIdentifier)]
    except x509.ExtensionNotFound:
        idp_urls = []

    if idp_urls and url not in idp_urls:
        result.warnings.append(
            f"Certificates won't include a CRL distribution point: Step CA's CRL names {', '.join(idp_urls)} as its "
            f"Issuing Distribution Point, expected {url}. Set crl.idpURL in Step CA's ca.json "
            f"(DOCKER_TINYPKI_CRL_IDP_URL in the bundle) to {url} and run bootstrap again.")
        return None

    return url


async def wait_for_stepca(wait_seconds: float) -> None:
    deadline = asyncio.get_running_loop().time() + wait_seconds
    last_error = None

    while True:
        try:
            async with httpx.AsyncClient(verify=False, timeout=5) as client:
                res = await client.get(TINYPKI_STEP_CA_URL + "/health")

            if res.status_code == 200 and res.json().get("status") == "ok":
                return

            last_error = f"HTTP {res.status_code}"
        except httpx.HTTPError as e:
            last_error = f"{e.__class__.__name__}: {e}"

        if asyncio.get_running_loop().time() >= deadline:
            raise BootstrapError(f"Step CA at {TINYPKI_STEP_CA_URL} is not healthy: {last_error}")

        logger.info("Waiting for Step CA...", error=last_error)
        await asyncio.sleep(2)


async def _ensure_managed_provisioner(sa: StepAdminClient, opts: BootstrapOptions, result: BootstrapResult) -> dict:
    with Session(engine) as session:
        stored = load_provisioner(session, MANAGED_PROVISIONER)

    remote = await sa.get_provisioner(MANAGED_PROVISIONER)
    template = {"template": _b64(x509_template(await crl_distribution_point(result)))}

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

    key = jwk.JWK.generate(kty="EC", crv="P-256", alg="ES256", use="sig")
    key["kid"] = key.thumbprint()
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
        save_provisioner(session, provisioner, make_default=True, replace=True)

    result.actions.append(f"Created provisioner '{MANAGED_PROVISIONER}' (key stored in TinyPKI only)")
    return provisioner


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


def _ensure_default_blueprint(provisioner_name: str, result: BootstrapResult) -> TinyBlueprint:
    with Session(engine) as session:
        blueprint = session.get(TinyBlueprint, DEFAULT_BLUEPRINT)

        if blueprint:
            return blueprint

        if session.exec(select(func.count()).select_from(TinyBlueprint)).one() > 0:
            blueprint = session.exec(select(TinyBlueprint)).first()
            return blueprint

        blueprint = TinyBlueprint(
            name=DEFAULT_BLUEPRINT,
            provisioner_name=provisioner_name,
            not_before="-1m",
            not_after_days=365,
            invitation_validity_days=7,
            key_algorithm="ECDSA/P-256/SHA-256",
            keygen_flow=KeygenFlow.CLIENT_SIDE,
            subject_mode=SubjectMode.DEFAULT,
        )
        session.add(blueprint)
        session.commit()
        session.refresh(blueprint)

    result.actions.append(f"Created blueprint '{DEFAULT_BLUEPRINT}'")
    return blueprint


async def create_admin_invitation(identity: str, created_by: Optional[str] = None) -> dict:
    """Invitation that makes `identity` a panel administrator (CN and DNS SAN = identity)."""
    with Session(engine) as session:
        blueprint = session.get(TinyBlueprint, DEFAULT_BLUEPRINT) or session.exec(select(TinyBlueprint)).first()

        if not blueprint:
            raise BootstrapError("No blueprint exists; run bootstrap first.")

        not_after_days = min(blueprint.not_after_days, 365)
        invitation, code = await create_invitation(
            session, blueprint, not_after_days, identity, [f"dns:{identity}"],
            grants_admin=True, created_by=created_by,
        )

        return {
            "id": invitation.id,
            "common_name": identity,
            "code": code,
            "url": f"{TINYPKI_PUBLIC_URL}/code" if TINYPKI_PUBLIC_URL else "/code",
            "expires_at": invitation.expires_at.isoformat(),
        }


async def _create_first_admin_invitation(first_admin: str, result: BootstrapResult) -> None:
    result.admin_invitation = await create_admin_invitation(first_admin)
    result.actions.append(f"Created invitation for the first administrator (CN={first_admin})")


async def bootstrap(opts: BootstrapOptions) -> BootstrapResult:
    result = BootstrapResult()
    managed = bool(opts.admin_provisioner)

    if managed == bool(opts.provisioner):
        raise BootstrapError("Specify either an admin provisioner (managed mode) or a provisioner (manual mode).")

    first_admin = opts.first_admin

    await wait_for_stepca(opts.wait_seconds)

    # pins Step CA's root on first use, unless TINYPKI_STEP_CA_ROOT_FINGERPRINT is set
    root = x509.load_pem_x509_certificate((await get_step_ca_root_pem()).encode("ascii"))
    result.root_fingerprint = root.fingerprint(hashes.SHA256()).hex()

    state = get_setting(SETTING_BOOTSTRAP) or {}

    if managed:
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

    _ensure_default_blueprint(provisioner_name, result)

    if not state.get("admin_invitation_created"):
        await _create_first_admin_invitation(first_admin, result)

    result.already_done = bool(state.get("completed_at"))

    set_setting(SETTING_BOOTSTRAP, {
        "completed_at": state.get("completed_at") or datetime.now(timezone.utc).isoformat(),
        "last_run_at": datetime.now(timezone.utc).isoformat(),
        "mode": "managed" if managed else "manual",
        "provisioner": provisioner_name,
        "admin_invitation_created": True,
    })
    return result


def is_bootstrapped() -> bool:
    return bool((get_setting(SETTING_BOOTSTRAP) or {}).get("completed_at"))
