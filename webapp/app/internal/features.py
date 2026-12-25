"""
Features that an installation turns on (TINYPKI_ENABLE_...) or off (TINYPKI_DISABLE_...) with environment variables, and the
one-time code that it can require for every certificate (TINYPKI_REQUIRE_CODE). See docs/feature-switches.md.

A feature that is turned off refuses everything that would use it, on the public endpoints and in the panel, before
anything else happens: nothing is looked up, sent or stored. What only reads or removes what exists already (lists,
deleting an invitation or a provider, blocking accounts, revoking certificates) keeps working, and nothing is deleted:
turned on again, the feature continues where it was.

Every certificate that TinyPKI issues for somebody goes through redeem_logic.lock_invitation(), which checks this once
more, so that a token handed out before the feature was turned off is of no use either.
"""
from enum import Enum
from typing import Callable, Optional

from sqlmodel import Session, select

from .exc import TinyPKIError, TinyPKIErrorReason
from ..config import DISABLE_GATEWAY, DISABLE_INVITATIONS, DISABLE_SELF_SERVICE, ENABLE_OAUTH, ENABLE_OIDC, REQUIRE_CODE
from ..dbmodels.tinypki import Account, Enrollment, EnrollmentKind, IdentityProvider, ProviderKind, TinyInvitation


class Feature(str, Enum):
    # identity providers of the kinds with the same names
    OIDC = "OIDC"
    OAUTH2 = "OAUTH2"
    # creating and redeeming invitations, also the ones to the panel
    INVITATIONS = "INVITATIONS"
    # certificates for signing in alone
    SELF_SERVICE = "SELF_SERVICE"
    # services behind the reverse proxy
    GATEWAY = "GATEWAY"


_NAMES = {
    Feature.OIDC: "Signing in with OpenID Connect providers is",
    Feature.OAUTH2: "Signing in with OAuth 2.0 providers is",
    Feature.INVITATIONS: "Invitations are",
    Feature.SELF_SERVICE: "Getting certificates without an invitation is",
    Feature.GATEWAY: "Access to services through the reverse proxy is",
}
DISABLED = frozenset(feature for feature, disabled in (
    (Feature.OIDC, not ENABLE_OIDC), (Feature.OAUTH2, not ENABLE_OAUTH), (Feature.INVITATIONS, DISABLE_INVITATIONS),
    (Feature.SELF_SERVICE, DISABLE_SELF_SERVICE), (Feature.GATEWAY, DISABLE_GATEWAY)) if disabled)
SIGN_IN = (Feature.OIDC, Feature.OAUTH2)


def check_any_enabled(*features: Feature) -> None:
    """Refuse if all of them are turned off."""
    if DISABLED.issuperset(features):
        raise TinyPKIError(403, TinyPKIErrorReason.FEATURE_DISABLED,
                           " ".join(f"{_NAMES[f]} turned off in this installation of TinyPKI." for f in features))


def needs_any(*features: Feature) -> Callable[[], None]:
    """Dependency of endpoints that are of no use without at least one of the features."""
    def check() -> None:
        check_any_enabled(*features)

    return check


# --- identity providers ---

def check_kind_enabled(kind: ProviderKind) -> None:
    check_any_enabled(Feature(kind.value))


def is_provider_enabled(provider: IdentityProvider) -> bool:
    return Feature(provider.kind.value) not in DISABLED


def check_provider_enabled(session: Session, name: Optional[str]) -> None:
    """Says nothing about providers that don't exist."""
    provider = session.get(IdentityProvider, name) if name else None

    if provider:
        check_kind_enabled(provider.kind)


def enabled_providers(session: Session) -> set[str]:
    """Names of the providers that can be used."""
    if DISABLED.issuperset(SIGN_IN):
        return set()

    return {p.name for p in session.exec(select(IdentityProvider)).all() if is_provider_enabled(p)}


# --- on the way to a certificate ---

def check_enrollment_enabled(session: Session, enrollment: Enrollment) -> None:
    if enrollment.kind is EnrollmentKind.INVITATION:
        check_any_enabled(Feature.INVITATIONS)
    elif enrollment.kind is EnrollmentKind.SELF_SERVICE:
        check_any_enabled(Feature.SELF_SERVICE)

    check_provider_enabled(session, enrollment.provider_name)


def check_code_required(*, email: Optional[str], phone: Optional[str], sign_in: Optional[dict]) -> None:
    """Refuse an invitation that would be redeemed without a one-time code, if this installation requires one."""
    if REQUIRE_CODE and not (email or phone or (sign_in or {}).get("email")):
        raise TinyPKIError(403, TinyPKIErrorReason.CODE_REQUIRED)


def check_invitation_enabled(session: Session, invitation: TinyInvitation) -> None:
    """Before it's redeemed. Self-service has invitations too, but only as records: it doesn't depend on that feature."""
    if invitation.self_service:
        check_any_enabled(Feature.SELF_SERVICE)
        account = session.get(Account, invitation.account_id)
        check_provider_enabled(session, account and account.provider_name)
    else:
        check_any_enabled(Feature.INVITATIONS)
        check_provider_enabled(session, (invitation.sign_in or {}).get("provider"))
        check_code_required(email=invitation.verify_email, phone=invitation.verify_phone, sign_in=invitation.sign_in)
