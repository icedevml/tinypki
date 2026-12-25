"""
Services behind the reverse proxy: who can use them.

The reverse proxy verifies the client certificate during the TLS handshake and then asks TinyPKI about every request
(routers/gateway.py). The certificate has to be valid, exactly as for the panel (client_auth.py), so revoking it ends the
access at once. It also has to come from a provisioner that the service trusts: anybody who can get a certificate from
another one, e.g. with ACME, could choose a name that belongs to somebody else. Then the service has to name one of the
certificate's identities, or a group with a rule that the certificate meets. Everything else is refused.
"""
import hashlib
import time
from dataclasses import dataclass
from typing import Annotated, Iterable, Optional

from cryptography import x509
from cryptography.x509.oid import NameOID
from pydantic import AfterValidator, BaseModel, Field, model_validator
from sqlmodel import Session, select

from .admins import cert_identities, normalize_identity, sign_in_provisioners
from .client_auth import valid_certificate, with_current_index
from .exc import TinyPKIError, TinyPKIErrorReason
from .features import DISABLED, Feature
from .identity import provider_issuer
from .validators import NonEmptyStr
from ..config import TINYPKI_PUBLIC_URL
from ..dbmodels.index import Certificate
from ..dbmodels.tinypki import AccessGroup, Account, IdentityProvider, Service, TinyInvitation
from ..dependencies import engine
from ..indexer import indexer

# Decisions to let somebody in are remembered this long, unless the index or the configuration changes before
CACHE_SECONDS = 5
CACHE_SIZE = 10_000


# --- rules ---

def _identity_pattern(value: str) -> str:
    value = normalize_identity(value)

    if "*" in value and not (value.startswith("*@") and len(value) > 2 and "*" not in value[1:] and "@" not in value[2:]):
        raise ValueError("\"*\" can only stand for everything before the @ of an e-mail address, e.g. *@example.com")

    return value


IdentityPattern = Annotated[NonEmptyStr, AfterValidator(_identity_pattern)]


class Rule(BaseModel):
    """Everything that is given has to match; one of the values is enough for each."""
    identities: list[IdentityPattern] = Field(
        default=[], examples=[["*@example.com"]],
        description="The certificate's CN, a DNS SAN or an e-mail SAN; *@example.com for all addresses of a domain")
    blueprints: list[NonEmptyStr] = Field(
        default=[], examples=[["employees"]], description="Blueprint with which TinyPKI issued the certificate")
    identity_providers: list[NonEmptyStr] = Field(
        default=[], examples=[[]], description="Identity provider that its owner signed in with to get it")
    provisioners: list[NonEmptyStr] = Field(default=[], examples=[[]])
    organizations: list[NonEmptyStr] = Field(default=[], examples=[[]], description="O of the certificate's subject")
    organizational_units: list[NonEmptyStr] = Field(default=[], examples=[[]], description="OU of the certificate's subject")

    model_config = {"extra": "forbid"}

    @model_validator(mode="after")
    def check_not_empty(self):
        if not any(self.model_dump().values()):
            raise ValueError("a rule needs at least one condition")

        return self


@dataclass(frozen=True)
class Facts:
    """What rules can ask about a certificate."""
    serial_no: str
    common_name: Optional[str]
    # normalized; the CN comes first
    identities: tuple[str, ...]
    email: Optional[str]
    organizations: tuple[str, ...]
    organizational_units: tuple[str, ...]
    provisioner: Optional[str]
    blueprint: Optional[str]
    identity_provider: Optional[str]

    @property
    def name(self) -> str:
        return next(iter(self.identities), self.serial_no)


def _subject_values(cert: x509.Certificate, oid: x509.ObjectIdentifier) -> tuple[str, ...]:
    return tuple(a.value for a in cert.subject.get_attributes_for_oid(oid) if isinstance(a.value, str))


def _emails(cert: x509.Certificate) -> list[str]:
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []

    return san.get_values_for_type(x509.RFC822Name)


def certificate_facts(session: Session, indexed: Certificate) -> Facts:
    cert = x509.load_pem_x509_certificate(indexed.cert_pem.encode("ascii"))
    invitation = session.exec(select(TinyInvitation).where(TinyInvitation.serial_no == indexed.serial_no)).first()
    account = session.get(Account, invitation.account_id) if invitation and invitation.account_id else None
    provider = session.get(IdentityProvider, account.provider_name) if account else None

    return Facts(
        serial_no=indexed.serial_no,
        common_name=next(iter(_subject_values(cert, NameOID.COMMON_NAME)), None),
        identities=tuple(cert_identities(cert)),
        email=next((normalize_identity(e) for e in _emails(cert)), None),
        organizations=_subject_values(cert, NameOID.ORGANIZATION_NAME),
        organizational_units=_subject_values(cert, NameOID.ORGANIZATIONAL_UNIT_NAME),
        provisioner=indexed.provisioner_name,
        blueprint=invitation.blueprint_name if invitation else None,
        # another service may have got the provider's name since
        identity_provider=provider.name if provider and provider_issuer(provider) == account.issuer else None,
    )


def _matches_identity(pattern: str, identities: Iterable[str]) -> bool:
    if pattern.startswith("*@"):
        return any(i.count("@") == 1 and i.endswith(pattern[1:]) and len(i) > len(pattern) - 1 for i in identities)

    return pattern in identities


def meets(rule: Rule, facts: Facts) -> bool:
    def one_of(allowed: list[str], *values: Optional[str]) -> bool:
        return not allowed or any(v in allowed for v in values if v is not None)

    return ((not rule.identities or any(_matches_identity(p, facts.identities) for p in rule.identities))
            and one_of(rule.blueprints, facts.blueprint)
            and one_of(rule.identity_providers, facts.identity_provider)
            and one_of(rule.provisioners, facts.provisioner)
            and one_of(rule.organizations, *facts.organizations)
            and one_of(rule.organizational_units, *facts.organizational_units))


# --- decisions ---

@dataclass(frozen=True)
class Decision:
    trusted: bool
    # the certificate's identities that the service names itself, and its groups that the certificate belongs to
    people: tuple[str, ...] = ()
    groups: tuple[str, ...] = ()

    @property
    def allowed(self) -> bool:
        return self.trusted and bool(self.people or self.groups)


def decide(service: Service, groups: dict[str, list[Rule]], default_provisioners: Iterable[str], facts: Facts) -> Decision:
    trusted = default_provisioners if service.provisioners is None else service.provisioners

    if facts.provisioner is None or facts.provisioner not in trusted:
        return Decision(trusted=False)

    return Decision(
        trusted=True,
        people=tuple(i for i in dict.fromkeys(facts.identities) if i in service.people),
        groups=tuple(g for g in service.groups if any(meets(rule, facts) for rule in groups.get(g, ()))),
    )


def load_groups(session: Session) -> dict[str, list[Rule]]:
    return {g.name: [Rule.model_validate(r) for r in g.rules] for g in session.exec(select(AccessGroup)).all()}


def groups_with(session: Session, field: str, name: str) -> list[str]:
    """Groups with a rule that names this blueprint or identity provider (a field of Rule)."""
    return [name_ for name_, rules in sorted(load_groups(session).items()) if any(name in getattr(r, field) for r in rules)]


def check_not_in_groups(session: Session, field: str, name: str) -> None:
    """Before deleting it: a new one with the same name would give access to everything that the old one did."""
    if groups := groups_with(session, field, name):
        raise TinyPKIError(400, TinyPKIErrorReason.UNABLE_TO_DELETE_RESOURCE_HAS_DEPENDENCIES,
                           f"Access groups have rules with it: {', '.join(groups)}. Change them first.")


def decide_all(session: Session, facts: Facts) -> list[tuple[Service, Decision]]:
    """For every service, also the ones that are turned off."""
    groups, provisioners = load_groups(session), sign_in_provisioners(session)
    return [(s, decide(s, groups, provisioners, facts))
            for s in session.exec(select(Service).order_by(Service.name)).all()]


def service_url(service: Service) -> str:
    # the port is a part of TinyPKI's own address: both are served by the same reverse proxy
    port = (TINYPKI_PUBLIC_URL or "").rpartition("//")[2].partition("/")[0].rpartition(":")[2]
    return f"https://{service.hostname}" + (f":{port}" if port.isdigit() else "")


# --- requests ---

@dataclass(frozen=True)
class Grant:
    facts: Facts
    decision: Decision
    send_identity: bool
    not_after: float


class AccessRefused(TinyPKIError):
    """The certificate is fine, but not for this service."""

    def __init__(self, facts: Facts, service: Service, decision: Decision):
        super().__init__(403, TinyPKIErrorReason.SERVICE_ACCESS_DENIED)
        self.facts, self.service, self.decision = facts, service.name, decision


class _Cache:
    """Only of grants, so that access somebody has just been given works at once."""

    def __init__(self):
        self._grants: dict[tuple[str, bytes], tuple[float, tuple, Grant]] = {}
        self.configuration = 0

    def generation(self) -> tuple:
        return self.configuration, indexer.generation

    def get(self, key: tuple[str, bytes]) -> Optional[Grant]:
        until, generation, grant = self._grants.get(key, (0, (), None))
        return grant if time.monotonic() < until and generation == self.generation() and time.time() <= grant.not_after \
            else None

    def put(self, key: tuple[str, bytes], generation: tuple, grant: Grant) -> None:
        if len(self._grants) >= CACHE_SIZE:
            self._grants.clear()

        self._grants[key] = (time.monotonic() + CACHE_SECONDS, generation, grant)


_cache = _Cache()


def forget_decisions() -> None:
    """After any change of services, groups or anything else that decides about access."""
    _cache.configuration += 1


def _authorize(hostname: str, cert: x509.Certificate) -> Grant:
    with Session(engine) as session:
        indexed = valid_certificate(session, cert)
        service = session.exec(select(Service).where(Service.hostname == hostname, Service.enabled)).first()

        if not service:
            raise TinyPKIError(404, TinyPKIErrorReason.OBJECT_NOT_FOUND, "There is no such service.")

        facts = certificate_facts(session, indexed)
        decision = decide(service, load_groups(session), sign_in_provisioners(session), facts)

        if not decision.allowed:
            raise AccessRefused(facts, service, decision)

        # these end up in headers, where a line break would start another one
        if not all(v.isprintable() for v in (facts.common_name or "", *facts.identities)):
            raise TinyPKIError(401, TinyPKIErrorReason.CLIENT_CERT_INVALID)

        return Grant(facts=facts, decision=decision, send_identity=service.send_identity,
                     not_after=cert.not_valid_after_utc.timestamp())


async def authorize(hostname: str, cert_der: bytes) -> tuple[Grant, bool]:
    """Whether the certificate's owner can use the service; an error if not. Also says if the decision is a new one."""
    if Feature.GATEWAY in DISABLED:
        raise TinyPKIError(403, TinyPKIErrorReason.FEATURE_DISABLED)

    key = (hostname, hashlib.sha256(cert_der).digest())

    if (grant := _cache.get(key)) and not indexer.is_stale():
        return grant, False

    # read before the decision: if anything changes in the meantime, the decision is only used for this request
    generation = _cache.generation()
    grant = await with_current_index(cert_der, lambda cert: _authorize(hostname, cert))
    _cache.put(key, generation, grant)
    return grant, True
