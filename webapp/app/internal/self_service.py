"""
Certificates without an invitation: a blueprint can be available to everybody who signs in with an identity provider,
or to those of them who meet its conditions. The names in the certificate come from the account, never from the user.

An issued certificate is recorded as an invitation that was created and redeemed by the account itself.
"""
import re
import time
from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field, field_validator, model_validator
from sqlalchemy import update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlmodel import Session, func, or_, select

from .admins import certificates_by_identity, invitation_names
from .exc import TinyPKIError, TinyPKIErrorReason
from .identity import Profile
from .validators import NonEmptyStr, validate_subject_alt_name
from ..dbmodels.index import Certificate, Revocation
from ..dbmodels.tinypki import Account, InvitationStatus, TinyInvitation
from ..indexer import indexer

TEMPLATE_ATTRIBUTES = ("id", "username", "name", "email")
_PLACEHOLDER = re.compile(r"\{([^{}]*)\}")
# what follows the last placeholder in dns:{username}.users.example.com: at least two whole labels
_FIXED_DOMAIN = re.compile(r"\}(\.[^.{}]+){2,}$")
# how long availability() remembers its answers, unless the index changes before
AVAILABILITY_SECONDS = 5
AVAILABILITY_SIZE = 1000
_NOT_REDEEMED = (InvitationStatus.CREATED, InvitationStatus.OPENED)


class ConditionOperator(str, Enum):
    # the attribute, or one of its values if it's a list, is one of the given ones
    ONE_OF = "ONE_OF"
    # the e-mail address belongs to one of the given domains
    EMAIL_DOMAIN = "EMAIL_DOMAIN"


class Condition(BaseModel):
    attribute: str = Field(examples=["groups"], description="An attribute from the provider's mapping")
    operator: ConditionOperator = Field(default=ConditionOperator.ONE_OF)
    values: list[NonEmptyStr] = Field(min_length=1, examples=[["staff"]])

    model_config = {"extra": "forbid"}

    @model_validator(mode="after")
    def check_operator(self):
        if self.operator is ConditionOperator.EMAIL_DOMAIN and self.attribute != "email":
            raise ValueError("EMAIL_DOMAIN is for the attribute \"email\"")
        if self.attribute == "email_verified":
            raise ValueError("addresses are always verified before they count; no condition is needed")

        return self

    def matches(self, profile: Profile) -> bool:
        found = profile.values(self.attribute)

        if self.operator is ConditionOperator.EMAIL_DOMAIN:
            domains = {v.lower().removeprefix("@") for v in self.values}
            return any(v.rpartition("@")[2].lower() in domains for v in found)

        if self.attribute == "email":
            return any(v in {w.lower() for w in self.values} for v in found)

        return any(v in self.values for v in found)


def _check_template(value: str) -> str:
    unknown = [p for p in _PLACEHOLDER.findall(value) if p not in TEMPLATE_ATTRIBUTES]

    if unknown or "{" in _PLACEHOLDER.sub("", value) or "}" in _PLACEHOLDER.sub("", value):
        raise ValueError(f"only these can be in braces: {', '.join(TEMPLATE_ATTRIBUTES)}")
    if not _PLACEHOLDER.search(value):
        raise ValueError("the name would be the same for everybody; use e.g. {username} or {email}")

    return value


class SelfService(BaseModel):
    provider: str = Field(examples=["GitHub"], description="Identity provider that collaborators sign in with")
    conditions: list[Condition] = Field(
        default=[], description="All of them have to be met. Empty: everybody who can sign in with the provider gets "
                                "a certificate, which is the whole world for public ones such as GitHub")
    common_name: Optional[NonEmptyStr] = Field(
        default=None, examples=["{username}"], description="With {id}, {username}, {name} or {email} of the account. Only for "
                                                           "showing: it gives access to nothing")
    subject_alt_names: list[NonEmptyStr] = Field(
        default=[], examples=[["email:{email}"]],
        description="At least one, with the same data and starting with dns: or email:. A value with a dot can only be used in a "
                    "DNS name that ends in a domain of yours, e.g. dns:{username}.users.tinypki.localhost")
    max_certificates: int = Field(default=3, ge=1, le=100, examples=[3],
                                  description="How many valid certificates one account can have")

    model_config = {"extra": "forbid"}

    @field_validator("common_name")
    @classmethod
    def check_common_name(cls, value: Optional[str]) -> Optional[str]:
        return value and _check_template(value)

    @field_validator("subject_alt_names")
    @classmethod
    def check_alt_names(cls, values: list[str]) -> list[str]:
        for value in values:
            # the types whose names TinyPKI can compare with the ones in other certificates
            if not value.startswith(("dns:", "email:")):
                raise ValueError(f"\"{value}\" must start with dns: or email:")
            if value.startswith("email:") and value != "email:{email}":
                # anything else would be an address that nobody has verified
                raise ValueError("the only e-mail address that can be used is email:{email}")
            _check_template(value)

        return values

    def uses_email(self) -> bool:
        templates = [self.common_name or "", *self.subject_alt_names]
        return any("{email}" in t for t in templates) or any(c.attribute == "email" for c in self.conditions)

    def is_eligible(self, profile: Profile) -> bool:
        return (not self.uses_email() or bool(profile.email)) and all(c.matches(profile) for c in self.conditions)

    def names(self, profile: Profile) -> tuple[Optional[str], list[str]]:
        """CN and SANs for an account; an error if its data can't be used for them."""
        if not self.subject_alt_names:
            # settings from before version 4.1, when the CN was enough
            raise TinyPKIError(400, TinyPKIErrorReason.NOT_ELIGIBLE,
                               "This certificate can't be issued until an administrator adds an alternative name to its blueprint.")

        def render(template: str) -> str:
            def value(match: re.Match) -> str:
                found = getattr(profile, match[1])

                if not found:
                    raise TinyPKIError(400, TinyPKIErrorReason.NOT_ELIGIBLE,
                                       f"Your account has no {match[1]}, which this certificate would contain.")
                return found

            return _PLACEHOLDER.sub(value, template)

        cn = render(self.common_name) if self.common_name else None
        sans = [render(t) for t in self.subject_alt_names]

        for template in self.subject_alt_names:
            # people often choose these data themselves, and could choose the name of any host
            if template.startswith("dns:") and "." in render(template[:template.rindex("}") + 1]) \
                    and not _FIXED_DOMAIN.search(template):
                raise TinyPKIError(400, TinyPKIErrorReason.NOT_ELIGIBLE,
                                   "Your account's data can't be used in a certificate: a DNS name with a dot from an account "
                                   "has to end in a fixed domain.")

        try:
            sans = [validate_subject_alt_name(s) for s in sans]
        except ValueError as e:
            raise TinyPKIError(400, TinyPKIErrorReason.NOT_ELIGIBLE, f"Your account's data can't be used in a certificate: {e}.")

        if any("*" in n for n in [cn or "", *sans]):
            raise TinyPKIError(400, TinyPKIErrorReason.NOT_ELIGIBLE, "Your account's data can't be used in a certificate: \"*\".")

        return cn, sans


def lock(session: Session, what: str) -> None:
    """
    Other requests that lock the same wait until this one's transaction ends. Needed where something is looked up first and
    then stored depending on what was found: requests are handled in several threads, also between the two.
    """
    session.exec(select(func.pg_advisory_xact_lock(func.hashtextextended(what, 0))))


def find_account(session: Session, profile: Profile) -> Optional[Account]:
    return session.exec(select(Account).where(Account.issuer == profile.issuer, Account.subject == profile.id)).first()


def check_not_blocked(account: Optional[Account]) -> None:
    if account and account.blocked:
        raise TinyPKIError(403, TinyPKIErrorReason.ACCOUNT_BLOCKED)


def save_account(session: Session, profile: Profile, provider_name: str, now: datetime) -> Account:
    # locked, because the same person can be new in two requests at once
    account = lock_account(session, profile, provider_name, now)
    account.provider_name, account.last_sign_in_at = provider_name, now
    account.username, account.name, account.email = profile.username, profile.name, profile.email
    session.add(account)
    session.commit()
    session.refresh(account)
    return account


def lock_account(session: Session, profile: Profile, provider_name: str, now: datetime) -> Account:
    """
    The account, created if it's new, which nobody else can change or lock until the transaction ends. Refuses a blocked one,
    also if it was blocked while this was waiting for it.
    """
    session.exec(pg_insert(Account).values(
        issuer=profile.issuer, subject=profile.id, provider_name=provider_name, username=profile.username, name=profile.name,
        email=profile.email, created_at=now, last_sign_in_at=now).on_conflict_do_nothing(index_elements=["issuer", "subject"]))
    account = session.exec(select(Account).where(Account.issuer == profile.issuer, Account.subject == profile.id)
                           .with_for_update().execution_options(populate_existing=True)).one()
    check_not_blocked(account)
    return account


def account_certificates(session: Session, account_ids: list[int], now: datetime) -> dict[int, list[Certificate]]:
    """Valid certificates of accounts, however they got them. Newest first."""
    out = {i: [] for i in account_ids}

    for account_id, cert in session.exec(
            select(TinyInvitation.account_id, Certificate)
            .join(Certificate, Certificate.serial_no == TinyInvitation.serial_no)
            .outerjoin(Revocation, Revocation.serial_no == Certificate.serial_no)
            .where(TinyInvitation.account_id.in_(account_ids), Revocation.serial_no.is_(None),
                   Certificate.time_not_after > now)
            .order_by(Certificate.time_not_before.desc())).all():
        out[account_id].append(cert)

    return out


def cancel_pending(session: Session, account_id: int, *, blueprint_name: Optional[str] = None, commit: bool = True) -> None:
    """Certificates that the account was about to get on its own."""
    query = update(TinyInvitation).where(TinyInvitation.account_id == account_id, TinyInvitation.self_service,
                                         TinyInvitation.status.in_(_NOT_REDEEMED))

    if blueprint_name is not None:
        query = query.where(TinyInvitation.blueprint_name == blueprint_name)

    session.exec(query.values(status=InvitationStatus.DELETED))

    if commit:
        session.commit()


def check_available(session: Session, account: Optional[Account], blueprint_name: str, settings: SelfService,
                    cn: Optional[str], sans: list[str], now: datetime) -> None:
    """Refuse when the account has enough certificates, or when a name isn't its own."""
    account_id = account.id if account else None

    if account:
        mine = session.exec(
            select(TinyInvitation.serial_no, TinyInvitation.status, Certificate.time_not_after, Revocation.serial_no)
            .outerjoin(Certificate, Certificate.serial_no == TinyInvitation.serial_no)
            .outerjoin(Revocation, Revocation.serial_no == TinyInvitation.serial_no)
            .where(TinyInvitation.account_id == account_id, TinyInvitation.blueprint_name == blueprint_name,
                   TinyInvitation.self_service,
                   or_(TinyInvitation.status == InvitationStatus.ISSUED,
                       # being issued right now
                       (TinyInvitation.status == InvitationStatus.LOCKED) & (TinyInvitation.expires_at > now)))).all()
        # one that isn't in the index yet was issued a moment ago
        count = sum(1 for _, _, until, revoked in mine if not revoked and (until is None or until > now))

        if count >= settings.max_certificates:
            raise TinyPKIError(400, TinyPKIErrorReason.CERTIFICATE_LIMIT)

    # Services recognize collaborators by the names in their certificates, so one name can't belong to two collaborators. It doesn't
    # matter which provisioner the other certificate is from.
    names = invitation_names(cn, sans)
    certificates = {c.serial_no for certs in certificates_by_identity(session, names, now, any_provisioner=True,
                                                                              include_common_names=True).values()
                    for c in certs}
    own = set(session.exec(select(TinyInvitation.serial_no).where(
        TinyInvitation.serial_no.in_(certificates), TinyInvitation.account_id == account_id)).all()) if account else set()

    if certificates - own:
        raise TinyPKIError(409, TinyPKIErrorReason.NAME_TAKEN)

    pending = session.exec(select(TinyInvitation).where(
        or_(TinyInvitation.status.in_([*_NOT_REDEEMED, InvitationStatus.LOCKED]),
            # issued a moment ago and not in the index yet, so it wasn't among the certificates above
            (TinyInvitation.status == InvitationStatus.ISSUED)
            & TinyInvitation.serial_no.not_in(select(Certificate.serial_no))),
        TinyInvitation.expires_at > now)).all()

    for invitation in pending:
        if account and invitation.account_id == account_id:
            continue
        if set(names) & set(invitation_names(invitation.subject_common_name, invitation.subject_alt_names)):
            raise TinyPKIError(409, TinyPKIErrorReason.NAME_TAKEN)


_availability: dict[tuple, tuple[float, int, Optional[str]]] = {}


def availability(session: Session, account: Optional[Account], blueprint_name: str, settings: SelfService,
                 cn: Optional[str], sans: list[str], now: datetime) -> Optional[str]:
    """
    What check_available() has against it, for showing it. The page asks again and again, and every answer takes going
    through all valid certificates, so it's remembered for a few seconds. Nothing is ever issued because of this answer.
    """
    key = (account.id if account else None, blueprint_name, settings.max_certificates, cn, *sans)
    until, generation, problem = _availability.get(key, (0, 0, None))

    if time.monotonic() < until and generation == indexer.generation:
        return problem

    # read before looking: if the index changes in the meantime, the answer isn't used again
    generation = indexer.generation

    try:
        check_available(session, account, blueprint_name, settings, cn, sans, now)
        problem = None
    except TinyPKIError as e:
        problem = e.message

    if len(_availability) >= AVAILABILITY_SIZE:
        _availability.clear()

    _availability[key] = (time.monotonic() + AVAILABILITY_SECONDS, generation, problem)
    return problem
