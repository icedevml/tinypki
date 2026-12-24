"""
Step CA's remotely managed configuration (provisioners, webhooks, name policy) as TinyPKI's API presents it, and its
conversion to and from the messages of Step CA's admin API (linkedca, as protobuf JSON).

Only what an open source Step CA really applies is modelled. It answers "not implemented" to EAB keys and to
policies of single provisioners and ACME accounts. A policy sent inside a provisioner is accepted, but only kept in
memory until the CA restarts, so it isn't offered either.
"""
import base64
import hashlib
import json
import re
from typing import Annotated, Any, Literal, Optional
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from jwcrypto import jwe
from jwcrypto.common import JWException
from jwcrypto.jwk import JWK
from pydantic import AfterValidator, BaseModel, Field, StringConstraints, model_validator

from .api_examples import ENCRYPTED_KEY, PROVISIONER_JWK, X509_TEMPLATE
from .duration import parse_duration, to_go_duration
from .x509_template import STEP_DEFAULT, STEP_SUBJECT, recognize, render
from .validators import Duration, NonEmptyStr
from ..stepapi.token import describe_key

ACMEChallenge = Literal["HTTP_01", "DNS_01", "TLS_ALPN_01", "DEVICE_ATTEST_01"]
ACMEAttestationFormat = Literal["APPLE", "STEP", "TPM", "ANDROID_KEY"]

# what Step CA enables when the list is empty
DEFAULT_CHALLENGES: list[ACMEChallenge] = ["HTTP_01", "DNS_01", "TLS_ALPN_01"]
DEFAULT_ATTESTATION_FORMATS: list[ACMEAttestationFormat] = ["APPLE", "STEP", "TPM", "ANDROID_KEY"]


def encode_base64(data: str) -> str:
    return base64.b64encode(data.encode("utf-8")).decode("ascii")


def decode_base64(data: Optional[str]) -> str:
    return base64.b64decode(data or "").decode("utf-8", errors="replace")


def _http_url(value: str) -> str:
    parsed = urlsplit(value)

    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("expected a http:// or https:// address")

    return value


# may be given in days and years, which Step CA gets as hours
StepDuration = Annotated[Duration, AfterValidator(to_go_duration)]
HttpUrl = Annotated[str, StringConstraints(strip_whitespace=True), AfterValidator(_http_url)]
# a part of ACME directory URLs and of admin API paths
ProvisionerName = Annotated[str, StringConstraints(strip_whitespace=True, max_length=128,
                                                   pattern=r"^[A-Za-z0-9][A-Za-z0-9 ._@+\-]*$")]
# a part of the path, and .Webhooks.<name> in templates
WebhookName = Annotated[str, StringConstraints(strip_whitespace=True, max_length=128,
                                               pattern=r"^[A-Za-z][A-Za-z0-9_\-]*$")]


# --- claims ---

class Durations(BaseModel):
    """
    Empty values are inherited from the CA's own configuration. Apart from Go's units (h, m, s), days (d) and years (y,
    365 days) are accepted too; Step CA stores them as hours, so that's how they are returned.
    """
    min: Optional[StepDuration] = Field(default=None, examples=["5m"])
    default: Optional[StepDuration] = Field(default=None, examples=["24h"])
    max: Optional[StepDuration] = Field(default=None, examples=["2160h"])

    @model_validator(mode="after")
    def check_order(self):
        # Step CA doesn't check all of these combinations itself
        known = [(name, value) for name in ("min", "default", "max") if (value := getattr(self, name))]

        for (a_name, a), (b_name, b) in zip(known, known[1:]):
            if parse_duration(a) > parse_duration(b):
                raise ValueError(f"the {a_name} duration ({a}) is greater than the {b_name} one ({b})")

        return self


# What Step CA uses for durations that neither the provisioner nor ca.json sets. ca.json can't be read remotely, so
# these stand for whatever is inherited.
X509_DEFAULTS = {"min": "5m", "default": "24h", "max": "24h"}
SSH_USER_DEFAULTS = {"min": "5m", "default": "16h", "max": "24h"}
SSH_HOST_DEFAULTS = {"min": "5m", "default": "720h", "max": "720h"}
_DURATION_LABELS = {"min": "shortest", "default": "default", "max": "longest"}


def _check_inherited(durations: Durations, defaults: dict[str, str], kind: str) -> None:
    """
    Durations that contradict an inherited one. Step CA stores a default outside of the inherited limits without
    a word, and then can't issue any certificate that doesn't ask for a validity.
    """
    for shorter, longer in (("min", "default"), ("default", "max"), ("min", "max")):
        a, b = getattr(durations, shorter), getattr(durations, longer)

        if bool(a) == bool(b) or parse_duration(a or defaults[shorter]) <= parse_duration(b or defaults[longer]):
            continue

        (given, value), missing = ((shorter, a), longer) if a else ((longer, b), shorter)
        raise ValueError(
            f"the {_DURATION_LABELS[given]} validity of {kind} certificates ({value}) contradicts the "
            f"{_DURATION_LABELS[missing]} one, which isn't set and is {defaults[missing]} by default in Step CA. "
            f"Set the {_DURATION_LABELS[missing]} one too")


class Claims(BaseModel):
    x509: Durations = Field(default=Durations(), examples=[{"min": "5m", "default": "24h", "max": "2160h"}])
    disable_renewal: bool = False
    allow_renewal_after_expiry: bool = False
    disable_smallstep_extensions: bool = Field(
        default=False, description="Leave out the extension naming the provisioner from certificates")
    ssh_enabled: bool = Field(default=False, description="Allow SSH certificates; needs an SSH CA in Step CA")
    ssh_user: Durations = Field(default=Durations(), examples=[{"min": "5m", "default": "16h", "max": "24h"}])
    ssh_host: Durations = Field(default=Durations(), examples=[{"min": "5m", "default": "720h", "max": "720h"}])

    @model_validator(mode="after")
    def check_inherited(self):
        _check_inherited(self.x509, X509_DEFAULTS, "X.509")

        if self.ssh_enabled:
            _check_inherited(self.ssh_user, SSH_USER_DEFAULTS, "SSH user")
            _check_inherited(self.ssh_host, SSH_HOST_DEFAULTS, "SSH host")

        return self


def claims_from_step(data: Optional[dict]) -> Optional[Claims]:
    if data is None:
        return None

    ssh = data.get("ssh") or {}

    # not validated: it's what the CA has, even if it were wrong
    def durations(value: Optional[dict]) -> Durations:
        return Durations.model_construct(**{k: (value or {}).get(k) or None for k in ("min", "default", "max")})

    return Claims.model_construct(
        x509=durations((data.get("x509") or {}).get("durations")),
        disable_renewal=data.get("disableRenewal", False),
        allow_renewal_after_expiry=data.get("allowRenewalAfterExpiry", False),
        disable_smallstep_extensions=data.get("disableSmallstepExtensions", False),
        ssh_enabled=ssh.get("enabled", False),
        ssh_user=durations(ssh.get("userDurations")),
        ssh_host=durations(ssh.get("hostDurations")),
    )


def claims_to_step(claims: Optional[Claims]) -> Optional[dict]:
    if claims is None:
        return None

    return {
        "x509": {"enabled": True, "durations": claims.x509.model_dump(exclude_none=True)},
        "ssh": {
            "enabled": claims.ssh_enabled,
            "userDurations": claims.ssh_user.model_dump(exclude_none=True),
            "hostDurations": claims.ssh_host.model_dump(exclude_none=True),
        },
        "disableRenewal": claims.disable_renewal,
        "allowRenewalAfterExpiry": claims.allow_renewal_after_expiry,
        "disableSmallstepExtensions": claims.disable_smallstep_extensions,
    }


# --- templates ---

class Template(BaseModel):
    template: str = Field(default="", examples=[X509_TEMPLATE], description="Go template of the certificate; empty: Step CA's default one")
    data: str = Field(default="", examples=['{"organization": "Example Ltd"}'], description="JSON object with additional values for the template")

    @model_validator(mode="after")
    def check_data(self):
        if self.data.strip():
            try:
                value = json.loads(self.data)
            except ValueError as e:
                raise ValueError(f"the template data isn't valid JSON: {e}")

            if not isinstance(value, dict):
                raise ValueError("the template data must be a JSON object")

        return self


def template_from_step(data: Optional[dict]) -> Optional[Template]:
    if not data:
        return None

    return Template.model_construct(template=decode_base64(data.get("template")), data=decode_base64(data.get("data")))


def template_to_step(template: Optional[Template]) -> Optional[dict]:
    if not template or not (template.template.strip() or template.data.strip()):
        return None

    return {
        **({"template": encode_base64(template.template)} if template.template.strip() else {}),
        **({"data": encode_base64(template.data)} if template.data.strip() else {}),
    }


def _crl_url(value: str) -> str:
    # it becomes a part of a Go template
    if not re.fullmatch(r"[!-~]+", value) or re.search(r'["\\\\<>`{}|^]', value):
        raise ValueError("the address contains characters that aren't allowed in a URL")

    return _http_url(value)


def _fixed_name(value: str) -> str:
    # it becomes a part of a Go template
    if "{{" in value or not value.isprintable():
        raise ValueError("the value contains characters that aren't allowed here")

    return value


FixedName = Annotated[str, StringConstraints(strip_whitespace=True, max_length=64), AfterValidator(_fixed_name)]
CertificateUsage = Literal["server", "client"]


class SimpleX509Template(BaseModel):
    """What can be set without writing a template."""
    usages: list[CertificateUsage] = Field(default=["server", "client"], min_length=1,
                                           description="Extended key usage: TLS server and client authentication")
    organization: Optional[FixedName] = Field(
        default=None, examples=["Example Ltd"], description="Put into every certificate. With any of these fields, only the Common Name is taken "
                                  "from the CSR's subject")
    organizational_unit: Optional[FixedName] = Field(default=None, examples=["IT"])
    country: Optional[Annotated[str, StringConstraints(strip_whitespace=True, to_upper=True,
                                                       pattern=r"^([A-Za-z]{2})?$")]] = Field(default=None, examples=["PL"])
    crl_url: Optional[Annotated[str, StringConstraints(strip_whitespace=True), AfterValidator(_crl_url)]] = Field(
        default=None, examples=["https://pki.example.com/public/api/crl"],
        description="CRL distribution point put into certificates")


def simple_template_from_step(data: Optional[dict]) -> Optional[SimpleX509Template]:
    """None if the template isn't one that TinyPKI writes."""
    template = template_from_step(data)

    if not template or not (template.template or template.data):
        return SimpleX509Template()

    if template.data.strip() or not (recognized := recognize(template.template)):
        return None

    return SimpleX509Template.model_construct(**recognized[1])


def _subject_source(data: Optional[dict]) -> str:
    recognized = recognize(template_from_step(data).template) if data else None
    return recognized[0] if recognized else STEP_SUBJECT


def base_template(data: Optional[dict]) -> str:
    """What a template made from simple settings, or written by hand from scratch, starts with."""
    return render(_subject_source(data))


def simple_template_to_step(simple: SimpleX509Template, old: Optional[dict]) -> Optional[dict]:
    return x509_template_to_step(Template(template=render(_subject_source(old), **simple.model_dump())))


def x509_template_to_step(template: Optional[Template]) -> Optional[dict]:
    # nothing is stored for Step CA's own default, so that it stays the default
    if template and template.template == STEP_DEFAULT and not template.data.strip():
        return None

    return template_to_step(template)


DEFAULT_SSH_TEMPLATE = """{
	"type": {{ toJson .Type }},
	"keyId": {{ toJson .KeyID }},
	"principals": {{ toJson .Principals }},
	"extensions": {{ toJson .Extensions }},
	"criticalOptions": {{ toJson .CriticalOptions }}
}"""


def ssh_template_to_step(template: Optional[Template]) -> Optional[dict]:
    if template and template.template == DEFAULT_SSH_TEMPLATE and not template.data.strip():
        return None

    return template_to_step(template)


# --- ACME ---

def _pem_bundle(value: str) -> str:
    if not value.strip():
        return ""

    try:
        certs = x509.load_pem_x509_certificates(value.encode("ascii"))
    except ValueError:
        raise ValueError("expected certificates in the PEM format")

    return "".join(c.public_bytes(Encoding.PEM).decode("ascii") for c in certs)


class ACMESettings(BaseModel):
    force_cn: bool = Field(default=False, description="Use the first SAN as the Common Name if there is none")
    require_eab: bool = Field(
        default=False, description="Refuse new accounts without External Account Binding. Open source Step CA can't "
                                   "create EAB keys, so no new account can be registered")
    challenges: list[ACMEChallenge] = Field(default=[], examples=[["HTTP_01", "TLS_ALPN_01"]],
                                            description="Empty: " + ", ".join(DEFAULT_CHALLENGES))
    attestation_formats: list[ACMEAttestationFormat] = Field(
        default=[], examples=[[]], description="For DEVICE_ATTEST_01. Empty: all of them")
    attestation_roots: Annotated[str, AfterValidator(_pem_bundle)] = Field(
        default="", examples=[""], description="PEM certificates trusted for attestation instead of the vendors' roots")
    terms_of_service: Optional[HttpUrl] = Field(default=None, examples=["https://pki.example.com/terms"])
    website: Optional[HttpUrl] = Field(default=None, examples=["https://pki.example.com"])
    caa_identities: list[NonEmptyStr] = Field(
        default=[], examples=[["ca.example.com"]], description="Host names the CA announces for use in CAA records")


def acme_from_step(data: dict) -> ACMESettings:
    return ACMESettings.model_construct(
        force_cn=data.get("forceCn", False),
        require_eab=data.get("requireEab", False),
        challenges=data.get("challenges", []),
        attestation_formats=data.get("attestationFormats", []),
        attestation_roots="".join(decode_base64(root).rstrip("\n") + "\n" for root in data.get("attestationRoots", [])),
        terms_of_service=data.get("termsOfService") or None,
        website=data.get("website") or None,
        caa_identities=data.get("caaIdentities", []),
    )


def acme_to_step(acme: ACMESettings) -> dict:
    roots = x509.load_pem_x509_certificates(acme.attestation_roots.encode("ascii")) if acme.attestation_roots else []

    return {
        "forceCn": acme.force_cn,
        "requireEab": acme.require_eab,
        "challenges": list(dict.fromkeys(acme.challenges)),
        "attestationFormats": list(dict.fromkeys(acme.attestation_formats)),
        "attestationRoots": [encode_base64(c.public_bytes(Encoding.PEM).decode("ascii")) for c in roots],
        "termsOfService": acme.terms_of_service or "",
        "website": acme.website or "",
        "caaIdentities": acme.caa_identities,
    }


def settings_revision(record: dict) -> str:
    """
    Changes whenever something that an update of the provisioner's settings would overwrite does, but not with different
    ways of storing the same settings.
    """
    acme = (record.get("details") or {}).get("ACME")
    models = [claims_from_step(record.get("claims")), template_from_step(record.get("x509Template")),
              template_from_step(record.get("sshTemplate")), acme_from_step(acme) if acme is not None else None]
    settings = [record["name"], *(m.model_dump() if m else None for m in models)]
    return hashlib.sha256(json.dumps(settings, sort_keys=True).encode("utf-8")).hexdigest()[:16]


# --- JWK ---

# the first one is the default
ProvisionerKeyAlgorithm = Literal["EC P-384", "RSA 2048", "RSA 3072", "RSA 4096", "EC P-256", "EC P-521", "Ed25519"]
DEFAULT_PROVISIONER_KEY_ALGORITHM: ProvisionerKeyAlgorithm = "EC P-384"

_KEY_PARAMETERS = {
    "EC P-256": {"kty": "EC", "crv": "P-256", "alg": "ES256"},
    "EC P-384": {"kty": "EC", "crv": "P-384", "alg": "ES384"},
    "EC P-521": {"kty": "EC", "crv": "P-521", "alg": "ES512"},
    "RSA 2048": {"kty": "RSA", "size": 2048, "alg": "RS256"},
    "RSA 3072": {"kty": "RSA", "size": 3072, "alg": "RS256"},
    "RSA 4096": {"kty": "RSA", "size": 4096, "alg": "RS256"},
    "Ed25519": {"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA"},
}


class JWKInfo(BaseModel):
    key_id: Optional[str] = Field(examples=[json.loads(PROVISIONER_JWK)["kid"]])
    algorithm: str = Field(examples=["EC P-384"])
    public_key: str = Field(examples=[PROVISIONER_JWK], description="JSON Web Key")
    has_encrypted_key: bool = Field(examples=[True], description="Step CA publishes the private key, encrypted with a password, so that "
                                                "Step CLI can use the provisioner")


class GenerateKey(BaseModel):
    mode: Literal["generate"]
    algorithm: ProvisionerKeyAlgorithm = DEFAULT_PROVISIONER_KEY_ALGORITHM
    password: Optional[str] = Field(
        default=None, min_length=8, examples=["choose-a-long-password"],
        description="Publish the private key in Step CA, encrypted with this password")


class ImportKey(BaseModel):
    mode: Literal["import"]
    public_key: str = Field(examples=[PROVISIONER_JWK], description="JSON Web Key or PEM")
    encrypted_key: str = Field(default="", examples=[ENCRYPTED_KEY], description="The private key as JWE, encrypted with a password")


class UnpublishKey(BaseModel):
    mode: Literal["unpublish"]


def jwk_from_step(data: dict) -> JWKInfo:
    public = json.loads(decode_base64(data.get("publicKey")) or "{}")

    return JWKInfo(
        key_id=public.get("kid"),
        algorithm=describe_key(public),
        public_key=json.dumps(public, indent=2),
        has_encrypted_key=bool(data.get("encryptedPrivateKey")),
    )


def generate_key(algorithm: ProvisionerKeyAlgorithm = DEFAULT_PROVISIONER_KEY_ALGORITHM) -> JWK:
    key = JWK.generate(**_KEY_PARAMETERS[algorithm], use="sig")
    key["kid"] = key.thumbprint()
    return key


def parse_public_key(value: str) -> dict:
    """The public part of a key given as JWK or PEM. ValueError if it can't be a provisioner's key."""
    value = value.strip()

    try:
        key = JWK.from_json(value) if value.startswith("{") else JWK.from_pem(value.encode("utf-8"))
        # a symmetric key has no public part
        public = key.export_public(as_dict=True)
    except (JWException, ValueError, TypeError):
        raise ValueError("Expected a public key (EC, RSA or Ed25519) as a JSON Web Key or PEM.")

    public.setdefault("kid", key.thumbprint())
    return public


def parse_encrypted_key(value: str) -> str:
    """A JWE as Step CLI writes it (compact or JSON), in the compact form."""
    token = jwe.JWE()

    try:
        token.deserialize(value.strip())
        return token.serialize(compact=True)
    except JWException:
        raise ValueError("The encrypted private key isn't a valid JWE.")


# --- webhooks ---

class BearerAuth(BaseModel):
    type: Literal["bearer"]
    token: str = Field(min_length=1, examples=["the-token-your-service-expects"])


class BasicAuth(BaseModel):
    type: Literal["basic"]
    username: NonEmptyStr = Field(examples=["step-ca"])
    password: str = Field(min_length=1, examples=["the-password-your-service-expects"])


class NoAuth(BaseModel):
    type: Literal["none"]


WebhookAuth = Annotated[BearerAuth | BasicAuth | NoAuth, Field(discriminator="type")]


def _webhook_url(value: str) -> str:
    # the path may contain template expressions
    parsed = urlsplit(value)

    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError("expected a https:// address")

    if "@" in parsed.netloc:
        raise ValueError("the address can't contain a user name or password")

    return value


class WebhookSettings(BaseModel):
    url: Annotated[str, StringConstraints(strip_whitespace=True), AfterValidator(_webhook_url)] = Field(
        examples=["https://hooks.example.com/step-ca/{{ .Token.sub }}"],
        description="May be a template, e.g. https://example.com/{{ .Token.sub }}")
    kind: Literal["ENRICHING", "AUTHORIZING"] = Field(
        examples=["AUTHORIZING"],
        description="ENRICHING: may refuse and adds data for the template; AUTHORIZING: decides about the final certificate")
    cert_type: Literal["ALL", "X509", "SSH"] = "ALL"
    disable_tls_client_auth: bool = Field(default=False, description="Don't present the CA's client certificate")


class WebhookOut(BaseModel):
    name: str = Field(examples=["inventory"])
    url: str = Field(examples=["https://hooks.example.com/step-ca/{{ .Token.sub }}"])
    # kinds for other provisioner types may already be there
    kind: str = Field(examples=["AUTHORIZING"])
    cert_type: str = Field(examples=["X509"])
    disable_tls_client_auth: bool = Field(examples=[False])
    auth: Literal["none", "bearer", "basic"] = Field(examples=["basic"])
    username: Optional[str] = Field(examples=["step-ca"], description="For basic")


def webhook_from_step(data: dict) -> WebhookOut:
    basic = data.get("basicAuth")

    return WebhookOut(
        name=data["name"],
        url=data.get("url", ""),
        kind=data.get("kind", "NO_KIND"),
        cert_type=data.get("certType", "ALL"),
        disable_tls_client_auth=data.get("disableTlsClientAuth", False),
        auth="bearer" if data.get("bearerToken") else "basic" if basic else "none",
        username=basic.get("username") if basic else None,
    )


def webhook_to_step(name: str, settings: WebhookSettings, auth: Optional[WebhookAuth], old: Optional[dict] = None) -> dict:
    """Without `auth`, the credentials of the `old` webhook are kept."""
    if isinstance(auth, BearerAuth):
        credentials = {"bearerToken": {"bearerToken": auth.token}}
    elif isinstance(auth, BasicAuth):
        credentials = {"basicAuth": {"username": auth.username, "password": auth.password}}
    elif auth is None and old:
        credentials = {key: old[key] for key in ("bearerToken", "basicAuth") if old.get(key)}
    else:
        credentials = {}

    return {
        "name": name,
        "url": settings.url,
        "kind": settings.kind,
        "certType": settings.cert_type,
        "disableTlsClientAuth": settings.disable_tls_client_auth,
        **credentials,
    }


# --- name policy ---

class X509Names(BaseModel):
    dns: list[NonEmptyStr] = Field(default=[], examples=[["*.example.com", "tinypki-admin"]])
    ips: list[NonEmptyStr] = Field(default=[], examples=[["10.0.0.0/24"]])
    emails: list[NonEmptyStr] = Field(default=[], examples=[["@example.com"]])
    uris: list[NonEmptyStr] = Field(default=[], examples=[["*.example.com"]])
    common_names: list[NonEmptyStr] = Field(default=[], examples=[["Example VPN"]], description="Exact Common Names")


class SSHHostNames(BaseModel):
    dns: list[NonEmptyStr] = Field(default=[], examples=[["*.example.com"]])
    ips: list[NonEmptyStr] = Field(default=[], examples=[["10.0.0.0/24"]])
    principals: list[NonEmptyStr] = Field(default=[], examples=[["db1"]])


class SSHUserNames(BaseModel):
    emails: list[NonEmptyStr] = Field(default=[], examples=[["@example.com"]])
    principals: list[NonEmptyStr] = Field(default=[], examples=[["janusz"]])


class X509Policy(BaseModel):
    allow: X509Names = X509Names()
    deny: X509Names = X509Names()
    allow_wildcard_names: bool = Field(default=False, description="Allow certificates for wildcards (*.example.com)")


class SSHHostPolicy(BaseModel):
    allow: SSHHostNames = SSHHostNames()
    deny: SSHHostNames = SSHHostNames()


class SSHUserPolicy(BaseModel):
    allow: SSHUserNames = SSHUserNames()
    deny: SSHUserNames = SSHUserNames()


class SSHPolicy(BaseModel):
    host: SSHHostPolicy = SSHHostPolicy()
    user: SSHUserPolicy = SSHUserPolicy()


def _has_names(value: Any) -> bool:
    if isinstance(value, dict):
        return any(_has_names(v) for v in value.values())

    return isinstance(value, list) and bool(value)


class NamePolicy(BaseModel):
    x509: X509Policy = X509Policy()
    ssh: SSHPolicy = SSHPolicy()

    # as a whole: the same names in "allow" and "deny" would make no sense
    model_config = {"json_schema_extra": {"examples": [{
        "x509": {
            "allow": {"dns": ["*.example.com", "tinypki-admin", "step"], "ips": ["10.0.0.0/24"],
                      "emails": ["@example.com"], "uris": [], "common_names": []},
            "deny": {"dns": ["secret.example.com"], "ips": [], "emails": [], "uris": [], "common_names": []},
            "allow_wildcard_names": False,
        },
        "ssh": {
            "host": {"allow": {"dns": ["*.example.com"], "ips": [], "principals": []},
                     "deny": {"dns": [], "ips": [], "principals": []}},
            "user": {"allow": {"emails": ["@example.com"], "principals": []},
                     "deny": {"emails": [], "principals": ["root"]}},
        },
    }]}}

    def is_empty(self) -> bool:
        return not _has_names(self.model_dump())


# the only names that differ in the admin API
_STEP_KEYS = {"common_names": "commonNames", "allow_wildcard_names": "allowWildcardNames"}


def _rename_keys(value: Any, names: dict[str, str]) -> Any:
    if not isinstance(value, dict):
        return value

    return {names.get(k, k): _rename_keys(v, names) for k, v in value.items()}


def policy_from_step(data: Optional[dict]) -> Optional[NamePolicy]:
    if data is None:
        return None

    policy = NamePolicy.model_validate(_rename_keys(data, {v: k for k, v in _STEP_KEYS.items()}))
    return None if policy.is_empty() else policy


def policy_to_step(policy: NamePolicy) -> dict:
    return _rename_keys(policy.model_dump(), _STEP_KEYS)


# Allows any name, like no policy at all. Without "x509" Step CA would store a null and couldn't update it any more.
NO_POLICY = {"x509": {}}
