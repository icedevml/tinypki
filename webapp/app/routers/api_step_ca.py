"""Configuration of Step CA itself, through its admin API (remote provisioner management)."""
import asyncio
import json
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Annotated, Literal, Optional
from urllib.parse import quote, urlsplit

import httpx
from fastapi import APIRouter, Body, Depends, HTTPException, Path, Request
from jwcrypto.jwk import JWK
from pydantic import BaseModel, Field
from sqlmodel import Session, select

from ..config import (STEPCA_URL, TINYPKI_ACME_URL, TINYPKI_CA_BUNDLE_DIR, TINYPKI_CRL_URL, TINYPKI_MANAGED_PROVISIONER,
                      TINYPKI_PUBLIC_URL, TINYPKI_STEP_ADMIN_SUBJECT)
from ..dbmodels.tinypki import TinyJWKProvisioner
from ..dependencies import get_session
from ..internal.admins import check_step_admin_name
from ..internal.api_examples import ENCRYPTED_KEY, PROVISIONER_JWK, X509_TEMPLATE, errors, examples
from ..internal.exc import ProvisionerNotFound, TinyPKIError, TinyPKIErrorReason
from ..internal.provisioner_store import save_provisioner
from ..internal.reserved_names import forget_reserved_names
from ..internal.server_cert import local_hostname
from ..internal.step_admin import tinypki_admin_client, verify_own_access
from ..internal.step_ca_config import (
    DEFAULT_SSH_TEMPLATE, NO_POLICY, ACMESettings, CertificateUsage, Claims, GenerateKey, ImportKey, JWKInfo, NamePolicy,
    ProvisionerName, SimpleX509Template, Template, UnpublishKey, WebhookAuth, WebhookName, WebhookOut, WebhookSettings,
    acme_from_step, acme_to_step, base_template, claims_from_step, claims_to_step, encode_base64, generate_key, jwk_from_step,
    parse_encrypted_key, parse_public_key, policy_from_step, policy_to_step, settings_revision,
    simple_template_from_step, simple_template_to_step, ssh_template_to_step, template_from_step, webhook_from_step,
    webhook_to_step, x509_template_to_step,
)
from ..internal.validators import NonEmptyStr
from ..internal.x509_template import crl_idp_urls
from ..middleware import app_logger
from ..stepapi.admin import ADMIN_TYPE_ADMIN, ADMIN_TYPE_SUPER_ADMIN, StepAdminClient, StepAdminError, issue_admin_identity
from ..stepapi.ca_fingerprint import get_step_ca_verify
from ..stepapi.provisioner import encrypt_jwk, get_provisioner_jwk, list_public_provisioners
from ..stepapi.sign import StepSignError

_R = TinyPKIErrorReason
_UNREACHABLE = (502, (_R.STEPCA_ERROR, "Unable to reach Step CA (ConnectError)."))
_NOT_FOUND = (404, _R.OBJECT_NOT_FOUND)
_NOT_MANAGED = (409, _R.STEPCA_NOT_MANAGED)
_UNSUPPORTED = (400, _R.UNSUPPORTED_PROVISIONER)

router = APIRouter(prefix="/api/step-ca", responses=errors(_UNREACHABLE))

Name = Annotated[str, Path(description="Name of the provisioner", examples=["office"])]
HookName = Annotated[str, Path(description="Name of the webhook", examples=["inventory"])]
AdminId = Annotated[str, Path(examples=["9d8c1a52-6f0e-4b57-8a35-0c1f7e2b4d96"])]

# one change at a time: provisioners are read, modified and written back as a whole
_write_lock = asyncio.Lock()

# the provisioner Caddy obtains the panel's certificate from
PROXY_ACME_PROVISIONER = "acme"


def _error(status_code: int, reason: TinyPKIErrorReason, message: Optional[str] = None) -> TinyPKIError:
    return TinyPKIError(status_code, reason, message)


@asynccontextmanager
async def _step_errors():
    """Pass on what Step CA says about a refused request."""
    try:
        yield
    except StepAdminError as e:
        # its 401 and 403 aren't about the user of the panel
        status = e.status_code if e.status_code in (400, 404, 409, 501) else 502
        raise _error(status, TinyPKIErrorReason.STEPCA_ERROR, f"Step CA: {e.message}")
    except StepSignError as e:
        raise _error(502, TinyPKIErrorReason.STEPCA_ERROR, f"Step CA: {e}")
    except httpx.HTTPError as e:
        raise _error(502, TinyPKIErrorReason.STEPCA_ERROR, f"Unable to reach Step CA ({e.__class__.__name__}).")


async def get_client():
    async with _step_errors():
        client = await tinypki_admin_client()

        if not client:
            raise _error(409, TinyPKIErrorReason.STEPCA_NOT_MANAGED)

        yield client


ClientDep = Annotated[StepAdminClient, Depends(get_client)]
SessionDep = Annotated[Session, Depends(get_session)]


def _audit(request: Request, action: str, **details) -> None:
    app_logger.info(f"Step CA configuration: {action}", by=request.state.auth_client_cert["identity"], **details)


async def _reverted_if_locked_out(revert) -> None:
    """Undo a change with which TinyPKI couldn't obtain its next admin certificate."""
    try:
        await verify_own_access()
    except (StepAdminError, StepSignError, httpx.HTTPError) as e:
        app_logger.warning("Reverting a change that locks TinyPKI out of Step CA", error=str(e))
        # with the admin certificate issued before the change
        await revert()
        raise _error(400, TinyPKIErrorReason.STEPCA_CHANGE_REVERTED,
                     f"{TinyPKIErrorReason.STEPCA_CHANGE_REVERTED.value} {e}")


# --- overview ---

class StepCAStatus(BaseModel):
    version: str = Field(examples=["0.31.0"])
    managed: bool = Field(examples=[True], description="TinyPKI can change Step CA's configuration")
    ssh_enabled: bool = Field(examples=[True], description="Step CA has SSH CA keys")
    url: str = Field(examples=["https://ca:9000"], description="How TinyPKI reaches Step CA")


@router.get("", summary="Step CA's version and capabilities")
async def route_status() -> StepCAStatus:
    async with _step_errors():
        async with httpx.AsyncClient(verify=await get_step_ca_verify(), timeout=10) as http:
            version, ssh = await asyncio.gather(http.get(STEPCA_URL + "/version"), http.get(STEPCA_URL + "/ssh/roots"))
            version.raise_for_status()

        return StepCAStatus(
            version=version.json()["version"],
            managed=await tinypki_admin_client() is not None,
            ssh_enabled=ssh.status_code == 200,
            url=STEPCA_URL,
        )


class CRLStatus(BaseModel):
    available: bool = Field(examples=[True], description="Step CA serves a CRL")
    url: Optional[str] = Field(examples=["https://pki.example.com/public/api/crl"],
                               description="Where this TinyPKI publishes the CRL")
    idp_urls: list[str] = Field(examples=[["https://pki.example.com/public/api/crl"]],
                                description="Issuing Distribution Points named by the CRL. If there are any, clients "
                                            "refuse the CRL for certificates that point to another address")


@router.get("/crl", summary="Addresses of Step CA's CRL")
async def route_crl() -> CRLStatus:
    async with _step_errors():
        async with httpx.AsyncClient(verify=await get_step_ca_verify(), timeout=10) as http:
            res = await http.get(STEPCA_URL + "/1.0/crl")

    available = res.status_code == 200
    return CRLStatus(available=available, url=TINYPKI_CRL_URL, idp_urls=crl_idp_urls(res.content) if available else [])


# --- provisioners ---

class ProvisionerSummary(BaseModel):
    name: str = Field(examples=["office"])
    type: str = Field(examples=["JWK"])
    in_step_ca: bool = Field(examples=[True], description="False: registered in TinyPKI, but Step CA doesn't have it (any more)")
    registered: bool = Field(examples=[True], description="TinyPKI holds its key and can issue certificates through it")
    is_default: bool = Field(examples=[False], description="TinyPKI's default provisioner")
    allows_sign_in: bool = Field(examples=[False], description="Administrators can sign in to TinyPKI with certificates issued through it")
    is_own: bool = Field(examples=[False], description="Created by TinyPKI's bootstrap; TinyPKI manages Step CA through it")
    max_duration: Optional[str] = Field(examples=["2160h"], description="Longest X.509 certificate; null: inherited from the CA")
    step_admins: list[str] = Field(examples=[[]], description="Subjects of Step CA administrators who sign in with this provisioner")


class ListProvisionersResponse(BaseModel):
    provisioners: list[ProvisionerSummary]


class ProvisionerDetails(ProvisionerSummary):
    claims: Optional[Claims] = Field(description="null: everything is inherited from the CA's configuration")
    x509_template: Optional[Template] = Field(examples=[None], description="null: Step CA's default template")
    x509_simple: Optional[SimpleX509Template] = Field(
        description="null: the template was written by hand (here or with any other tool)")
    required_usages: list[CertificateUsage] = Field(examples=[[]], description="Can't be removed from x509_simple.usages")
    x509_base_template: str = Field(examples=[X509_TEMPLATE], description="The template without any simple settings, to start writing from")
    ssh_template: Optional[Template] = Field(examples=[None], description="null: Step CA's default template")
    ssh_base_template: str = Field(examples=[DEFAULT_SSH_TEMPLATE])
    revision: str = Field(examples=["5b0c9f1e7a3d2468"], description="For updates; changes with the settings")
    jwk: Optional[JWKInfo] = Field(description="null for ACME")
    acme: Optional[ACMESettings] = Field(examples=[None], description="null for JWK")
    acme_directory: Optional[str] = Field(
        examples=[None], description="The address for ACME clients. null for JWK, and for the provisioner that the bundled "
                                     "Caddy keeps to itself")
    webhooks: list[WebhookOut]
    key_locked: bool = Field(examples=[False], description="The key can't be changed here")
    used_by_proxy: bool = Field(examples=[False], description="The bundled Caddy obtains the panel's certificate from it")


class ProvisionerSettings(BaseModel):
    name: ProvisionerName = Field(examples=["office"])
    claims: Optional[Claims] = None
    x509_template: Optional[Template] = Field(default=None, description="null: Step CA's default template")
    x509_simple: Optional[SimpleX509Template] = Field(
        default=None, description="Instead of x509_template; refused if the provisioner has a template written by hand")
    ssh_template: Optional[Template] = Field(default=None, description="JWK only")
    acme: Optional[ACMESettings] = Field(default=None, description="Required for ACME")


class ProvisionerCreate(ProvisionerSettings):
    type: Literal["JWK", "ACME"]
    key: Optional[Annotated[GenerateKey | ImportKey, Field(discriminator="mode")]] = Field(
        default=None, description="Required for JWK")
    register_in_tinypki: bool = Field(default=False, description="Keep a generated key in TinyPKI, to issue certificates "
                                                                 "through the provisioner")


class ProvisionerUpdate(ProvisionerSettings):
    revision: Optional[str] = Field(
        default=None, description="The revision these settings are based on. The update is refused if the provisioner "
                                  "has been changed since; null: overwrite")
    key: Optional[Annotated[GenerateKey | ImportKey | UnpublishKey, Field(discriminator="mode")]] = Field(
        default=None, description="Replace a JWK provisioner's key; null keeps it")


_SETTINGS = {
    "name": "office",
    "claims": {"x509": {"min": "5m", "default": "24h", "max": "90d"}, "disable_renewal": False,
               "allow_renewal_after_expiry": False, "disable_smallstep_extensions": False, "ssh_enabled": False},
    "x509_simple": {"usages": ["server", "client"], "organization": "Example Ltd", "organizational_unit": "IT", "country": "PL",
                    "crl_url": "https://pki.example.com/public/api/crl"},
}
_ACME_SETTINGS = {
    "name": "servers",
    "claims": {"x509": {"min": "1h", "default": "30d", "max": "90d"}},
    "acme": {"force_cn": True, "challenges": ["HTTP_01", "TLS_ALPN_01"], "website": "https://pki.example.com"},
}
_REVISION = {"revision": "5b0c9f1e7a3d2468"}
_GENERATED_KEY = {"mode": "generate", "algorithm": "EC P-384", "password": "choose-a-long-password"}

_CREATE_EXAMPLES = examples(
    jwk=("JWK, with a new key", {
        "type": "JWK", **_SETTINGS, "key": _GENERATED_KEY, "register_in_tinypki": True}),
    imported=("JWK, with a key created with Step CLI", {
        "type": "JWK", "name": "deployment",
        "key": {"mode": "import", "public_key": PROVISIONER_JWK, "encrypted_key": ENCRYPTED_KEY}}),
    acme=("ACME", {"type": "ACME", **_ACME_SETTINGS}),
)
_UPDATE_EXAMPLES = examples(
    settings=("Change the settings of a JWK provisioner", {**_SETTINGS, **_REVISION}),
    key=("Replace its key too", {**_SETTINGS, **_REVISION, "key": _GENERATED_KEY}),
    template=("Use a template written by hand", {
        "name": "office", "x509_template": {"template": X509_TEMPLATE, "data": ""}, **_REVISION}),
    acme=("Change an ACME provisioner", {**_ACME_SETTINGS, **_REVISION}),
)


def _provisioner_id(admin: dict) -> Optional[str]:
    return admin.get("provisionerId") or admin.get("provisioner_id")


def _summary(name: str, type_: str, registered: dict[str, TinyJWKProvisioner], *, max_duration: Optional[str] = None,
             step_admins: Optional[list[str]] = None, in_step_ca: bool = True) -> dict:
    # only a JWK provisioner can be the one registered in TinyPKI
    stored = registered.get(name) if type_ == "JWK" else None

    return {
        "name": name, "type": type_, "in_step_ca": in_step_ca, "registered": stored is not None,
        "is_default": bool(stored and stored.is_default),
        "allows_sign_in": bool(stored and stored.allows_sign_in),
        "is_own": stored is not None and name == TINYPKI_MANAGED_PROVISIONER,
        "max_duration": max_duration, "step_admins": sorted(step_admins or []),
    }


def _registered(session: Session) -> dict[str, TinyJWKProvisioner]:
    return {p.name: p for p in session.exec(select(TinyJWKProvisioner)).all()}


async def _provisioner_names(client: StepAdminClient) -> dict[str, str]:
    """By id. Step CA's administrators refer to ids, which only the complete records contain."""
    records = await asyncio.gather(*(client.get_provisioner(p["name"]) for p in await list_public_provisioners()))
    return {r["id"]: r["name"] for r in records if r}


async def _load(client: StepAdminClient, name: str) -> dict:
    """The provisioner's complete record, including secrets."""
    record = await client.get_provisioner(name)

    if not record:
        raise _error(404, TinyPKIErrorReason.OBJECT_NOT_FOUND)

    if record.get("type") not in ("JWK", "ACME"):
        raise _error(400, TinyPKIErrorReason.UNSUPPORTED_PROVISIONER)

    return record


async def _admins_of(client: StepAdminClient, record: dict) -> list[dict]:
    return [a for a in await client.list_admins() if _provisioner_id(a) == record["id"]]


def _key_obstacle(is_own: bool, admins: list[dict]) -> Optional[str]:
    if is_own:
        return "The key of TinyPKI's own provisioner can't be changed here."

    # whoever knows the key can act as these administrators, which TinyPKI's administrators aren't meant to do by
    # accident (it isn't a security boundary: docs/security-guidelines.md)
    if any(_admin_type(a) == "SUPER_ADMIN" for a in admins):
        return "A super administrator of Step CA signs in with this provisioner. Change its key with Step CLI."

    return None


def _used_by_proxy(record: dict) -> bool:
    return (record["type"] == "ACME" and record["name"] == PROXY_ACME_PROVISIONER
            and bool(TINYPKI_CA_BUNDLE_DIR) and not local_hostname())


def _acme_directory(record: dict) -> Optional[str]:
    if record["type"] != "ACME" or (TINYPKI_ACME_URL and record["name"] == PROXY_ACME_PROVISIONER):
        return None

    return f"{TINYPKI_ACME_URL or STEPCA_URL + '/acme'}/{quote(record['name'], safe='')}/directory"


def _required_usages(record: dict, is_own: bool, admins: list[dict]) -> list[CertificateUsage]:
    """What TinyPKI and Step CA need the provisioner's certificates for."""
    usages = []

    # the panel's certificate
    if _used_by_proxy(record) or (is_own and TINYPKI_CA_BUNDLE_DIR and local_hostname()):
        usages.append("server")

    # signing in to the panel and to Step CA's admin API
    if is_own or admins:
        usages.append("client")

    return usages


async def _details(client: StepAdminClient, session: Session, record: dict) -> ProvisionerDetails:
    claims = claims_from_step(record.get("claims"))
    data = record.get("details") or {}
    is_jwk = record["type"] == "JWK"
    admins = await _admins_of(client, record)
    summary = _summary(record["name"], record["type"], _registered(session),
                       max_duration=claims.x509.max if claims else None, step_admins=[a["subject"] for a in admins])

    return ProvisionerDetails.model_construct(
        **summary,
        key_locked=not is_jwk or _key_obstacle(summary["is_own"], admins) is not None,
        claims=claims,
        x509_template=template_from_step(record.get("x509Template")),
        x509_simple=simple_template_from_step(record.get("x509Template")),
        required_usages=_required_usages(record, summary["is_own"], admins),
        x509_base_template=base_template(record.get("x509Template")),
        ssh_base_template=DEFAULT_SSH_TEMPLATE,
        revision=settings_revision(record),
        ssh_template=template_from_step(record.get("sshTemplate")),
        jwk=jwk_from_step(data.get("JWK") or {}) if is_jwk else None,
        acme=None if is_jwk else acme_from_step(data.get("ACME") or {}),
        acme_directory=_acme_directory(record),
        webhooks=[webhook_from_step(w) for w in record.get("webhooks") or []],
        used_by_proxy=_used_by_proxy(record),
    )


def _apply_settings(record: dict, body: ProvisionerSettings) -> dict:
    """A copy of the record with new settings. Everything TinyPKI doesn't know about stays as it is."""
    is_jwk = record["type"] == "JWK"

    if is_jwk and body.acme:
        raise _error(400, TinyPKIErrorReason.STEPCA_ERROR, "A JWK provisioner has no ACME settings.")

    if not is_jwk and (not body.acme or body.ssh_template or (body.claims and body.claims.ssh_enabled)):
        raise _error(400, TinyPKIErrorReason.STEPCA_ERROR,
                     "An ACME provisioner needs its ACME settings and can't issue SSH certificates.")

    if body.x509_simple:
        if body.x509_template:
            raise _error(400, TinyPKIErrorReason.STEPCA_ERROR, "Set either x509_simple or x509_template.")

        if not simple_template_from_step(record.get("x509Template")):
            raise _error(409, TinyPKIErrorReason.PROVISIONER_CHANGED,
                         "The certificate template was written by hand, so simple settings can't be applied to it.")

        x509_template = simple_template_to_step(body.x509_simple, record.get("x509Template"))
    else:
        x509_template = x509_template_to_step(body.x509_template)

    new = {**record, "name": body.name}

    for key, value in (("claims", claims_to_step(body.claims)), ("x509Template", x509_template),
                       ("sshTemplate", ssh_template_to_step(body.ssh_template))):
        new.pop(key, None)

        if value is not None:
            new[key] = value

    if not is_jwk:
        new["details"] = {"ACME": {**((record.get("details") or {}).get("ACME") or {}), **acme_to_step(body.acme)}}

    return new


def _new_key(key: GenerateKey | ImportKey) -> tuple[dict, Optional[JWK]]:
    """The JWK part of a provisioner's record, and the private key if it was generated here."""
    if isinstance(key, GenerateKey):
        private = generate_key(key.algorithm)
        public, encrypted = private.export_public(as_dict=True), encrypt_jwk(private, key.password) if key.password else ""
    else:
        private = None

        try:
            public = parse_public_key(key.public_key)
            encrypted = parse_encrypted_key(key.encrypted_key) if key.encrypted_key.strip() else ""
        except ValueError as e:
            raise _error(400, TinyPKIErrorReason.STEPCA_ERROR, str(e))

    details = {"publicKey": encode_base64(json.dumps(public))}

    if encrypted:
        details["encryptedPrivateKey"] = encode_base64(encrypted)

    return details, private


def _register(session: Session, record: dict, private: JWK, *, replace: bool) -> None:
    save_provisioner(session, {
        "id": record.get("id"), "type": "JWK", "name": record["name"],
        "key": private.export_public(as_dict=True), "jwk": private.export_private(as_dict=True),
    }, make_default=False, replace=replace)


@router.get("/provisioners", summary="List all provisioners of Step CA")
async def route_list_provisioners(session: SessionDep) -> ListProvisionersResponse:
    """Works without managing Step CA too, but then Step CA's administrators aren't known."""
    async with _step_errors():
        public, client = await list_public_provisioners(), await tinypki_admin_client()
        admins: dict[str, list[str]] = {}

        if client:
            names = await _provisioner_names(client)

            for admin in await client.list_admins():
                if name := names.get(_provisioner_id(admin)):
                    admins.setdefault(name, []).append(admin["subject"])

    registered = _registered(session)
    rows = [_summary(p["name"], p["type"], registered, step_admins=admins.get(p["name"]),
                     max_duration=(p.get("claims") or {}).get("maxTLSCertDuration")) for p in public]
    present = {p["name"] for p in public if p["type"] == "JWK"}
    rows += [_summary(name, "JWK", registered, in_step_ca=False) for name in registered if name not in present]

    return ListProvisionersResponse(provisioners=sorted(rows, key=lambda r: r["name"].lower()))


@router.get("/provisioners/{name}", summary="A provisioner's settings",
            responses=errors(_UNSUPPORTED, _NOT_FOUND, _NOT_MANAGED))
async def route_get_provisioner(name: Name, client: ClientDep, session: SessionDep) -> ProvisionerDetails:
    """Secrets of webhooks are never returned."""
    return await _details(client, session, await _load(client, name))


@router.post("/provisioners", status_code=201, summary="Create a JWK or ACME provisioner", responses=errors(
    (400, (_R.STEPCA_ERROR, "A JWK provisioner needs a key.")),
    _NOT_MANAGED,
    (409, _R.PROVISIONER_ALREADY_EXISTS),
))
async def route_create_provisioner(body: Annotated[ProvisionerCreate, Body(openapi_examples=_CREATE_EXAMPLES)],
                                   request: Request, client: ClientDep, session: SessionDep) -> ProvisionerDetails:
    private = None
    record = {"type": body.type, "details": {"ACME": {}}}

    if body.type == "JWK":
        if not body.key:
            raise _error(400, TinyPKIErrorReason.STEPCA_ERROR, "A JWK provisioner needs a key.")

        details, private = await asyncio.to_thread(_new_key, body.key)
        record["details"] = {"JWK": details}

        if private and not body.key.password and not body.register_in_tinypki:
            raise _error(400, TinyPKIErrorReason.STEPCA_ERROR,
                         "Set a password or keep the key in TinyPKI; otherwise nobody could use the provisioner.")

    if body.register_in_tinypki:
        if not private:
            raise _error(400, TinyPKIErrorReason.STEPCA_ERROR, "Only a key generated here can be kept in TinyPKI.")

        if session.get(TinyJWKProvisioner, body.name):
            raise _error(409, TinyPKIErrorReason.PROVISIONER_ALREADY_EXISTS)

    async with _write_lock:
        created = await client.create_provisioner(_apply_settings(record, body))

        if body.register_in_tinypki:
            try:
                _register(session, created, private, replace=False)
            except Exception:
                await client.delete_provisioner(body.name)
                raise

    _audit(request, "provisioner created", name=body.name, type=body.type)
    return await _details(client, session, await _load(client, body.name))


@router.put("/provisioners/{name}", summary="Update a provisioner", responses=errors(
    _UNSUPPORTED,
    (400, (_R.STEPCA_ERROR, "An ACME provisioner has no key.")),
    (400, _R.STEPCA_CHANGE_REVERTED),
    _NOT_FOUND,
    _NOT_MANAGED,
    (409, _R.PROVISIONER_CHANGED),
    (409, _R.PROVISIONER_IN_USE),
))
async def route_update_provisioner(name: Name, body: Annotated[ProvisionerUpdate, Body(openapi_examples=_UPDATE_EXAMPLES)],
                                   request: Request, client: ClientDep, session: SessionDep) -> ProvisionerDetails:
    """
    Replaces all settings; webhooks have their own endpoints. Changes of TinyPKI's own provisioner are reverted if
    TinyPKI couldn't manage Step CA with them. Running TinyPKI's bootstrap again resets that provisioner's claims and
    template.
    """
    async with _write_lock:
        old = await _load(client, name)

        if body.revision and body.revision != settings_revision(old):
            raise _error(409, TinyPKIErrorReason.PROVISIONER_CHANGED)

        new = _apply_settings(old, body)
        stored = _registered(session).get(name) if old["type"] == "JWK" else None
        is_own = stored is not None and name == TINYPKI_MANAGED_PROVISIONER
        admins = await _admins_of(client, old)
        private = None

        if body.x509_simple and (missing := set(_required_usages(old, is_own, admins)) - set(body.x509_simple.usages)):
            raise _error(409, TinyPKIErrorReason.PROVISIONER_IN_USE,
                         f"TinyPKI or a Step CA administrator needs certificates of this provisioner for "
                         f"{' and '.join(sorted(missing))} authentication.")

        if body.name != name and (stored or admins):
            # Step CA finds administrators by the provisioner's old name until it's restarted
            raise _error(409, TinyPKIErrorReason.PROVISIONER_IN_USE,
                         "A provisioner registered in TinyPKI or used by Step CA administrators can't be renamed.")

        if body.key:
            if old["type"] != "JWK":
                raise _error(400, TinyPKIErrorReason.STEPCA_ERROR, "An ACME provisioner has no key.")

            if obstacle := _key_obstacle(is_own, admins):
                raise _error(409, TinyPKIErrorReason.PROVISIONER_IN_USE, obstacle)

            if isinstance(body.key, UnpublishKey):
                if admins and not stored:
                    raise _error(409, TinyPKIErrorReason.PROVISIONER_IN_USE,
                                 "Step CA administrators need the published key to sign in.")

                details = {"publicKey": old["details"]["JWK"]["publicKey"]}
            else:
                details, private = await asyncio.to_thread(_new_key, body.key)

                if stored and not private:
                    raise _error(409, TinyPKIErrorReason.PROVISIONER_IN_USE,
                                 "TinyPKI would lose access to the provisioner. Generate the key here, or stop using "
                                 "the provisioner in TinyPKI first.")

                if not details.get("encryptedPrivateKey") and (admins or not stored) and private:
                    raise _error(400, TinyPKIErrorReason.STEPCA_ERROR,
                                 "Set a password; otherwise nobody could use the provisioner.")

            new["details"] = {"JWK": details}

        await client.update_provisioner(name, new)

        if is_own:
            await _reverted_if_locked_out(lambda: client.update_provisioner(body.name, old))

        if stored and private:
            try:
                _register(session, new, private, replace=True)
            except Exception:
                await client.update_provisioner(body.name, old)
                raise

    _audit(request, "provisioner updated", name=name, new_name=body.name, key=body.key.mode if body.key else None)
    return await _details(client, session, await _load(client, body.name))


@router.delete("/provisioners/{name}", status_code=204, summary="Delete a provisioner from Step CA", responses=errors(
    _UNSUPPORTED,
    _NOT_FOUND,
    _NOT_MANAGED,
    (409, (_R.PROVISIONER_IN_USE, "TinyPKI issues certificates through this provisioner. Stop using it in TinyPKI first.")),
))
async def route_delete_provisioner(name: Name, request: Request, client: ClientDep, session: SessionDep):
    """
    Certificates issued through it stay valid, but can't be renewed. Not for provisioners registered in TinyPKI, or ones
    that Step CA administrators sign in with (Step CA would delete these administrators too).
    """
    async with _write_lock:
        record = await _load(client, name)

        if record["type"] == "JWK" and session.get(TinyJWKProvisioner, name):
            raise _error(409, TinyPKIErrorReason.PROVISIONER_IN_USE,
                         "TinyPKI issues certificates through this provisioner. Stop using it in TinyPKI first.")

        if admins := await _admins_of(client, record):
            raise _error(409, TinyPKIErrorReason.PROVISIONER_IN_USE,
                         f"Step CA administrators sign in with this provisioner: "
                         f"{', '.join(a['subject'] for a in admins)}. Remove them first.")

        await client.delete_provisioner(name)

    _audit(request, "provisioner deleted", name=name)


# --- webhooks ---

class WebhookCreate(WebhookSettings):
    name: WebhookName = Field(examples=["inventory"])
    auth: WebhookAuth


class WebhookUpdate(WebhookSettings):
    auth: Optional[WebhookAuth] = Field(default=None, description="null keeps the current credentials")


_WEBHOOK = {"url": "https://hooks.example.com/step-ca/{{ .Token.sub }}", "kind": "AUTHORIZING", "cert_type": "X509",
            "disable_tls_client_auth": False}
_WEBHOOK_AUTH = {"type": "basic", "username": "step-ca", "password": "the-password-your-service-expects"}
_WEBHOOK_CREATE_EXAMPLES = examples(
    authorizing=("Asks an external service whether to issue the certificate", {
        "name": "inventory", **_WEBHOOK, "auth": _WEBHOOK_AUTH}),
    enriching=("Adds data for the template (.Webhooks.people)", {
        "name": "people", "url": "https://hooks.example.com/people", "kind": "ENRICHING", "cert_type": "ALL",
        "auth": {"type": "bearer", "token": "the-token-your-service-expects"}}),
)
_WEBHOOK_UPDATE_EXAMPLES = examples(
    settings=("Keep the credentials", _WEBHOOK),
    credentials=("Change the credentials too", {**_WEBHOOK, "auth": _WEBHOOK_AUTH}),
)


class CreatedWebhook(BaseModel):
    secret: str = Field(examples=["c2hvd24tb25seS1vbmNlLWluLXRoaXMtcmVzcG9uc2U="],
                        description="Signs requests (X-Smallstep-Signature, HMAC-SHA256 with the Base64-decoded secret). "
                                    "Never returned again")


async def _load_for_webhooks(client: StepAdminClient, name: str) -> dict:
    record = await _load(client, name)

    if name == TINYPKI_MANAGED_PROVISIONER:
        raise _error(409, TinyPKIErrorReason.PROVISIONER_IN_USE,
                     "TinyPKI's own provisioner can't have webhooks: if one stopped responding, TinyPKI couldn't manage "
                     "Step CA any more, not even to remove it.")

    return record


def _find_webhook(record: dict, webhook_name: str) -> dict:
    for webhook in record.get("webhooks") or []:
        if webhook["name"] == webhook_name:
            return webhook

    raise _error(404, TinyPKIErrorReason.OBJECT_NOT_FOUND)


@router.post("/provisioners/{name}/webhooks", status_code=201, summary="Add a webhook to a provisioner",
             responses=errors(_NOT_FOUND, _NOT_MANAGED, (409, _R.PROVISIONER_IN_USE)))
async def route_create_webhook(name: Name, body: Annotated[WebhookCreate, Body(openapi_examples=_WEBHOOK_CREATE_EXAMPLES)],
                               request: Request, client: ClientDep) -> CreatedWebhook:
    async with _write_lock:
        await _load_for_webhooks(client, name)
        created = await client.create_webhook(name, webhook_to_step(body.name, body, body.auth))

    _audit(request, "webhook created", provisioner=name, name=body.name)
    return CreatedWebhook(secret=created["secret"])


@router.put("/provisioners/{name}/webhooks/{webhook_name}", status_code=204, summary="Update a webhook",
            responses=errors(_NOT_FOUND, _NOT_MANAGED))
async def route_update_webhook(name: Name, webhook_name: HookName,
                               body: Annotated[WebhookUpdate, Body(openapi_examples=_WEBHOOK_UPDATE_EXAMPLES)],
                               request: Request, client: ClientDep):
    async with _write_lock:
        old = _find_webhook(await _load_for_webhooks(client, name), webhook_name)
        await client.update_webhook(name, webhook_to_step(webhook_name, body, body.auth, old))

    _audit(request, "webhook updated", provisioner=name, name=webhook_name)


@router.delete("/provisioners/{name}/webhooks/{webhook_name}", status_code=204, summary="Delete a webhook",
               responses=errors(_NOT_FOUND, _NOT_MANAGED))
async def route_delete_webhook(name: Name, webhook_name: HookName, request: Request, client: ClientDep):
    async with _write_lock:
        _find_webhook(await _load(client, name), webhook_name)
        await client.delete_webhook(name, webhook_name)

    _audit(request, "webhook deleted", provisioner=name, name=webhook_name)


# --- name policy ---

class RequiredName(BaseModel):
    name: str = Field(examples=["tinypki-admin"])
    reason: Literal["STEP_ADMIN", "PANEL"] = Field(examples=["STEP_ADMIN"])


class PolicyResponse(BaseModel):
    policy: Optional[NamePolicy] = Field(description="null: any name is allowed")
    required_names: list[RequiredName] = Field(
        examples=[[{"name": "step", "reason": "STEP_ADMIN"}, {"name": "tinypki-admin", "reason": "STEP_ADMIN"},
                   {"name": "pki.example.com", "reason": "PANEL"}]],
        description="DNS names an X.509 policy has to allow: Step CA's administrators (Step CA refuses a policy that "
                    "locks them out) and the panel's host name (its certificate couldn't be renewed)")


async def _policy_response(client: StepAdminClient) -> PolicyResponse:
    policy, admins = await client.get_policy(), await client.list_admins()
    names = [RequiredName(name=s, reason="STEP_ADMIN") for s in sorted({a["subject"] for a in admins})]

    if host := urlsplit(TINYPKI_PUBLIC_URL or "").hostname:
        names.append(RequiredName(name=host, reason="PANEL"))

    return PolicyResponse(policy=policy_from_step(policy), required_names=names)


@router.get("/policy", summary="Names Step CA may issue certificates for", responses=errors(_NOT_MANAGED))
async def route_get_policy(client: ClientDep) -> PolicyResponse:
    return await _policy_response(client)


@router.put("/policy", summary="Set the name policy", responses=errors(
    (400, (_R.STEPCA_ERROR, "The policy has no rules. Delete it to allow any name.")),
    (400, _R.STEPCA_CHANGE_REVERTED),
    _NOT_MANAGED,
))
async def route_set_policy(body: NamePolicy, request: Request, client: ClientDep) -> PolicyResponse:
    """
    Applies to all provisioners, immediately. Open source Step CA has no policies of single provisioners. Refused if it
    would lock out a Step CA administrator or TinyPKI.
    """
    if body.is_empty():
        raise _error(400, TinyPKIErrorReason.STEPCA_ERROR, "The policy has no rules. Delete it to allow any name.")

    async with _write_lock:
        old = await client.get_policy()
        await (client.create_policy if old is None else client.update_policy)(policy_to_step(body))
        # Step CA itself doesn't check the Common Name rules
        await _reverted_if_locked_out(lambda: client.update_policy(old or NO_POLICY))

    _audit(request, "name policy set")
    return await _policy_response(client)


@router.delete("/policy", status_code=204, summary="Delete the name policy", responses=errors(_NOT_MANAGED))
async def route_delete_policy(request: Request, client: ClientDep):
    """Replaces it with an empty one, because Step CA doesn't start any more after its own deletion of a policy."""
    async with _write_lock:
        if await client.get_policy() is not None:
            await client.update_policy(NO_POLICY)

    _audit(request, "name policy deleted")


# --- Step CA's administrators ---

class StepAdminOut(BaseModel):
    id: str = Field(examples=["9d8c1a52-6f0e-4b57-8a35-0c1f7e2b4d96"])
    subject: str = Field(examples=["anna"])
    provisioner: Optional[str] = Field(examples=["admin"])
    type: Literal["ADMIN", "SUPER_ADMIN"] = Field(examples=["ADMIN"])
    is_own: bool = Field(examples=[False], description="TinyPKI's own administrator")


class ListStepAdminsResponse(BaseModel):
    admins: list[StepAdminOut]


class SuperAdminLogin(BaseModel):
    """
    TinyPKI's own Step CA administrator deliberately isn't a super administrator, so changing administrators needs
    the password of one. It's used for this request only and never stored.

    This guards against mistakes; it isn't a security boundary. An administrator of TinyPKI who writes certificate
    templates can obtain a certificate that Step CA accepts as a super administrator's (docs/security-guidelines.md).
    """
    subject: NonEmptyStr = Field(default="step", examples=["step"])
    provisioner: NonEmptyStr = Field(default="admin", examples=["admin"], description="A JWK provisioner")
    password: str = Field(min_length=1, examples=["the-provisioner-password"])


class SuperAdminRequest(BaseModel):
    login: SuperAdminLogin


class StepAdminCreate(SuperAdminRequest):
    subject: NonEmptyStr = Field(examples=["anna"])
    provisioner: NonEmptyStr = Field(examples=["admin"])
    type: Literal["ADMIN", "SUPER_ADMIN"] = "ADMIN"


class StepAdminUpdate(SuperAdminRequest):
    type: Literal["ADMIN", "SUPER_ADMIN"] = Field(examples=["SUPER_ADMIN"])


_ADMIN_CHANGE_ERRORS = errors(
    (403, _R.STEPCA_LOGIN_FAILED),
    _NOT_FOUND,
    _NOT_MANAGED,
    (409, (_R.PROVISIONER_IN_USE, "TinyPKI manages Step CA as this administrator.")),
    (409, (_R.LAST_ADMIN, "The last super administrator of Step CA can't be removed.")),
)

ADMIN_TYPES = {"ADMIN": ADMIN_TYPE_ADMIN, "SUPER_ADMIN": ADMIN_TYPE_SUPER_ADMIN}


async def _super_admin(login: SuperAdminLogin, client: StepAdminClient) -> StepAdminClient:
    failed = _error(403, TinyPKIErrorReason.STEPCA_LOGIN_FAILED)

    try:
        provisioner = await get_provisioner_jwk(login.provisioner, password=login.password)
        identity = await issue_admin_identity(provisioner, login.subject)
        signed_in = StepAdminClient(identity)
        await signed_in.list_admins()
    except (ProvisionerNotFound, HTTPException, KeyError, StepAdminError) as e:
        app_logger.info("Step CA super administrator login failed", error=e.__class__.__name__)
        raise failed
    except StepSignError as e:
        # the password is right, but e.g. a webhook or the provisioner's settings prevent it
        raise _error(403, TinyPKIErrorReason.STEPCA_LOGIN_FAILED,
                     f"Step CA didn't issue a certificate for this super administrator: {e}")

    record = await client.get_provisioner(login.provisioner)
    is_super = any(a["subject"] == login.subject and _provisioner_id(a) == record["id"]
                   and _admin_type(a) == "SUPER_ADMIN" for a in await client.list_admins())

    if not is_super:
        raise failed

    return signed_in


def _admin_type(admin: dict) -> str:
    return "SUPER_ADMIN" if admin.get("type") in (ADMIN_TYPE_SUPER_ADMIN, "SUPER_ADMIN") else "ADMIN"


async def _find_admin(client: StepAdminClient, admin_id: str, *, removes_super: bool) -> dict:
    admins = await client.list_admins()
    admin = next((a for a in admins if a["id"] == admin_id), None)

    if not admin:
        raise _error(404, TinyPKIErrorReason.OBJECT_NOT_FOUND)

    if admin["subject"] == TINYPKI_STEP_ADMIN_SUBJECT:
        raise _error(409, TinyPKIErrorReason.PROVISIONER_IN_USE, "TinyPKI manages Step CA as this administrator.")

    # Step CA's own count is wrong after a type was changed with Step CLI, until it's restarted
    supers = [a for a in admins if _admin_type(a) == "SUPER_ADMIN"]

    if removes_super and [a["id"] for a in supers] == [admin_id]:
        raise _error(409, TinyPKIErrorReason.LAST_ADMIN, "The last super administrator of Step CA can't be removed.")

    return admin


@router.get("/admins", summary="List Step CA's administrators", responses=errors(_NOT_MANAGED))
async def route_list_step_admins(client: ClientDep) -> ListStepAdminsResponse:
    """They manage Step CA with Step CLI. This is unrelated to TinyPKI's administrators (`/api/admins`)."""
    admins, names = await asyncio.gather(client.list_admins(), _provisioner_names(client))

    return ListStepAdminsResponse(admins=sorted((
        StepAdminOut(id=a["id"], subject=a["subject"], provisioner=names.get(_provisioner_id(a)), type=_admin_type(a),
                     is_own=a["subject"] == TINYPKI_STEP_ADMIN_SUBJECT) for a in admins
    ), key=lambda a: a.subject))


@router.post("/admins", status_code=201, summary="Add a Step CA administrator", responses=errors(
    (403, _R.STEPCA_LOGIN_FAILED),
    _NOT_MANAGED,
    (409, _R.STEP_ADMIN_NAME_HAS_CERTIFICATES),
))
async def route_create_step_admin(body: StepAdminCreate, request: Request, client: ClientDep,
                                  session: SessionDep) -> StepAdminOut:
    """
    Refused while unexpired certificates with this name exist from the same provisioner, revoked or not: Step CA would
    accept them as the administrator's.
    """
    async with _write_lock:
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        await asyncio.to_thread(check_step_admin_name, session, body.subject, body.provisioner, now)
        signed_in = await _super_admin(body.login, client)
        created = await signed_in.create_admin(body.subject, body.provisioner, ADMIN_TYPES[body.type])

    forget_reserved_names()
    _audit(request, "administrator added", subject=body.subject, type=body.type, login=body.login.subject)
    return StepAdminOut(id=created["id"], subject=body.subject, provisioner=body.provisioner, type=body.type, is_own=False)


@router.post("/admins/{admin_id}/type", status_code=204, summary="Change a Step CA administrator's type",
             responses=_ADMIN_CHANGE_ERRORS)
async def route_update_step_admin(admin_id: AdminId, body: StepAdminUpdate, request: Request, client: ClientDep):
    """
    The administrator is removed and added again, with a new id, because Step CA miscounts its super administrators
    after changing a type.
    """
    async with _write_lock:
        admin = await _find_admin(client, admin_id, removes_super=body.type == "ADMIN")

        if _admin_type(admin) == body.type:
            return

        provisioner = (await _provisioner_names(client)).get(_provisioner_id(admin))

        if (admin["subject"], provisioner) == (body.login.subject, body.login.provisioner):
            raise _error(409, TinyPKIErrorReason.PROVISIONER_IN_USE,
                         "Sign in as another super administrator to change this one.")

        signed_in = await _super_admin(body.login, client)
        await signed_in.delete_admin(admin_id)

        try:
            await signed_in.create_admin(admin["subject"], provisioner, ADMIN_TYPES[body.type])
        except (StepAdminError, httpx.HTTPError):
            await signed_in.create_admin(admin["subject"], provisioner, ADMIN_TYPES[_admin_type(admin)])
            raise

    _audit(request, "administrator changed", subject=admin["subject"], type=body.type, login=body.login.subject)


@router.post("/admins/{admin_id}/remove", status_code=204, summary="Remove a Step CA administrator",
             responses=_ADMIN_CHANGE_ERRORS)
async def route_remove_step_admin(admin_id: AdminId, body: SuperAdminRequest, request: Request, client: ClientDep):
    async with _write_lock:
        admin = await _find_admin(client, admin_id, removes_super=True)
        await (await _super_admin(body.login, client)).delete_admin(admin_id)

    forget_reserved_names()
    _audit(request, "administrator removed", subject=admin["subject"], login=body.login.subject)
