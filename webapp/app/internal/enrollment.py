"""
The way to a certificate that needs more than an invitation code: signing in with an identity provider, and confirming
an e-mail address or a phone number with a one-time code.

What has been proven is kept in the database (dbmodels' Enrollment) and belongs to one browser, which holds the key to
it in a cookie. It never counts for anybody else who has the same invitation code. When nothing is missing any more,
the browser gets the same token as with an ordinary invitation (redeem_logic.create_api_redeem_token).
"""
import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

import structlog
from fastapi import Request, Response
from sqlalchemy import delete, func, update
from sqlmodel import Session, select

from .admins import forget_unused_admin, invitation_identities, invitation_names
from .exc import TinyPKIError, TinyPKIErrorReason
from .features import check_enrollment_enabled, check_kind_enabled
from .identity import IdentityError, Profile, authorization_request, fetch_user_data, map_profile
from .invitation_logic import create_invitation
from .messages import send_code
from .self_service import (SelfService, availability, cancel_pending, check_available, check_not_blocked, find_account, lock,
                           lock_account, save_account)
from ..config import LOG_NAME, REQUIRE_CODE, derive_key
from ..dbmodels.tinypki import (Account, Enrollment, EnrollmentKind, IdentityProvider, InvitationStatus, TinyBlueprint,
                                TinyInvitation, VerificationCode)

logger = structlog.stdlib.get_logger(LOG_NAME)

# the prefix makes browsers accept it only from this host, over HTTPS
COOKIE = "__Host-tinypki-enrollment"
LIFETIME = timedelta(minutes=30)
# how long a certificate can be collected after the last step of the self-service
SELF_SERVICE_VALIDITY = "15m"

CODE_LIFETIME = timedelta(minutes=10)
CODE_INTERVAL = timedelta(minutes=1)
CODES_PER_DAY = 10
CODE_ATTEMPTS = 5
# Wrong codes after which an invitation can't be used any more, or without one, after which the account is blocked. The
# attempts are counted for the invitation or the account: asking for another code, signing in again, or starting over in
# another browser gives no new ones. With only a million codes, somebody who may go on would find the right one eventually.
WRONG_CODES_LIMIT = 5

_CODE_KEY = derive_key("verification-code/v1")


def utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


# Marks the answers to an administrator's test. Providers send everybody back to the portal, but the test's cookie belongs to
# the panel, so the portal passes them on
TEST_STATE = "test."


# --- the cookie ---

def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def start_enrollment(session: Session, response: Response, kind: EnrollmentKind, **fields) -> Enrollment:
    now = utc_now()
    # other requests may be deleting the same ones; two that wait for each other would both fail
    session.exec(delete(Enrollment).where(Enrollment.id.in_(
        select(Enrollment.id).where(Enrollment.expires_at < now).with_for_update(skip_locked=True))))
    session.exec(delete(VerificationCode).where(VerificationCode.id.in_(
        select(VerificationCode.id).where(VerificationCode.created_at < now - timedelta(days=1)).with_for_update(skip_locked=True))))

    token = secrets.token_urlsafe(32)
    enrollment = Enrollment(id=_hash(token), kind=kind, expires_at=now + LIFETIME, **fields)
    session.add(enrollment)
    session.commit()
    session.refresh(enrollment)
    # Lax: it has to arrive with the redirect from the identity provider, but never with another website's requests
    response.set_cookie(COOKIE, token, max_age=int(LIFETIME.total_seconds()), path="/", secure=True, httponly=True,
                        samesite="lax")
    return enrollment


def find_enrollment(session: Session, request: Request) -> Optional[Enrollment]:
    token = request.cookies.get(COOKIE)
    enrollment = session.get(Enrollment, _hash(token)) if token else None
    return enrollment if enrollment and enrollment.expires_at > utc_now() else None


def get_enrollment(session: Session, request: Request, *kinds: EnrollmentKind) -> Enrollment:
    enrollment = find_enrollment(session, request)

    if not enrollment or enrollment.kind not in kinds:
        raise TinyPKIError(403, TinyPKIErrorReason.ENROLLMENT_EXPIRED)

    check_enrollment_enabled(session, enrollment)
    return enrollment


def end_enrollment(session: Session, request: Request, response: Response) -> None:
    if enrollment := find_enrollment(session, request):
        session.delete(enrollment)
        session.commit()

    response.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="lax")


def enrollment_profile(enrollment: Enrollment) -> Optional[Profile]:
    return Profile(**enrollment.profile) if enrollment.profile and enrollment.kind is not EnrollmentKind.TEST else None


def enrollment_invitation(session: Session, enrollment: Enrollment) -> TinyInvitation:
    invitation = session.get(TinyInvitation, enrollment.invitation_id)

    if invitation.status is not InvitationStatus.OPENED or invitation.expires_at <= utc_now():
        raise TinyPKIError(403, TinyPKIErrorReason.REDEEM_CODE_EXPIRED)

    return invitation


# --- what is still missing ---

@dataclass
class Step:
    """provider is given for signing in, destination (email:<address> or phone:<number>) for confirming with a code"""
    provider: Optional[str] = None
    destination: Optional[str] = None

    @property
    def id(self) -> str:
        """How the browser refers to a destination, which it may not know in full."""
        return hashlib.sha256((self.destination or "").encode("utf-8")).hexdigest()[:16]

    @property
    def type(self) -> str:
        return "SIGN_IN" if self.provider else self.destination.partition(":")[0].upper()

    @property
    def hint(self) -> Optional[str]:
        """Enough to recognize the address, without telling it to somebody who only has the code."""
        if not self.destination:
            return None

        channel, _, value = self.destination.partition(":")

        if channel == "phone":
            return f"{value[:3]} ••• {value[-3:]}"

        user, _, domain = value.rpartition("@")
        return f"{user[0]}•••@{domain}"


def needs_enrollment(invitation: TinyInvitation) -> bool:
    return bool(invitation.verify_email or invitation.verify_phone or invitation.sign_in)


def _is_proven(enrollment: Enrollment, profile: Optional[Profile], destination: str) -> bool:
    # the provider's word for the address isn't enough where a code is always required
    return destination in enrollment.verified \
        or bool(not REQUIRE_CODE and profile and profile.email_verified and destination == f"email:{profile.email}")


def _invitation_destinations(invitation: TinyInvitation) -> list[str]:
    destinations = [f"email:{e.lower()}" for e in ((invitation.sign_in or {}).get("email"), invitation.verify_email) if e]

    if invitation.verify_phone:
        destinations.append(f"phone:{invitation.verify_phone}")

    return list(dict.fromkeys(destinations))


def invitation_steps(enrollment: Enrollment, invitation: TinyInvitation) -> list[Step]:
    profile = enrollment_profile(enrollment)
    sign_in = invitation.sign_in or {}
    steps = [Step(provider=sign_in["provider"])] if sign_in and not profile else []
    return steps + [Step(destination=d) for d in _invitation_destinations(invitation) if not _is_proven(enrollment, profile, d)]


def self_service_steps(enrollment: Enrollment, settings: SelfService) -> list[Step]:
    profile = enrollment_profile(enrollment)

    if not (REQUIRE_CODE or settings.uses_email()):
        return []
    if not profile.email:
        raise TinyPKIError(403, TinyPKIErrorReason.CODE_REQUIRED, "This installation of TinyPKI issues certificates only "
                           "after a one-time code sent by e-mail has been entered, and your account has no e-mail address.")

    email = f"email:{profile.email}"
    return [] if _is_proven(enrollment, profile, email) else [Step(destination=email)]


def is_code_confirmed(enrollment: Enrollment, invitation: TinyInvitation) -> bool:
    """Whether codes were entered for every address and number of whoever gets the certificate."""
    if enrollment.kind is EnrollmentKind.INVITATION:
        destinations = _invitation_destinations(invitation)
    else:
        profile = enrollment_profile(enrollment)
        destinations = [f"email:{profile.email}"] if profile and profile.email else []

    return bool(destinations) and set(destinations) <= set(enrollment.verified)


@dataclass
class Offer:
    """A certificate that the account can get on its own."""
    blueprint: TinyBlueprint
    settings: SelfService
    steps: list[Step]
    common_name: Optional[str] = None
    subject_alt_names: list[str] = ()
    # why the account can't get it at the moment
    problem: Optional[str] = None


def self_service_blueprints(session: Session, provider: Optional[str] = None) -> list[tuple[TinyBlueprint, SelfService]]:
    blueprints = session.exec(select(TinyBlueprint).order_by(TinyBlueprint.name)).all()
    found = [(b, SelfService(**b.self_service)) for b in blueprints if b.self_service]
    return [(b, s) for b, s in found if provider in (None, s.provider)]


def self_service_offers(session: Session, enrollment: Enrollment) -> list[Offer]:
    profile, offers = enrollment_profile(enrollment), []
    account = find_account(session, profile)
    check_not_blocked(account)

    for blueprint, settings in self_service_blueprints(session, enrollment.provider_name):
        if not settings.is_eligible(profile):
            continue

        offer = Offer(blueprint, settings, [])
        offers.append(offer)

        try:
            offer.steps = self_service_steps(enrollment, settings)
            offer.common_name, offer.subject_alt_names = settings.names(profile)

            # whether a name is taken is told only to somebody whose name it is
            if not offer.steps:
                offer.problem = availability(session, account, blueprint.name, settings, offer.common_name,
                                             offer.subject_alt_names, utc_now())
        except TinyPKIError as e:
            offer.problem = e.message

    return offers


# --- signing in ---

async def begin_sign_in(session: Session, enrollment: Enrollment, *, choose_account: bool = False) -> str:
    """The identity provider's address to send the browser to."""
    provider = session.get(IdentityProvider, enrollment.provider_name)

    if not provider:
        raise TinyPKIError(404, TinyPKIErrorReason.NO_SUCH_IDENTITY_PROVIDER)

    check_kind_enabled(provider.kind)
    state = {name: secrets.token_urlsafe(32) for name in ("state", "nonce", "verifier")}

    if enrollment.kind is EnrollmentKind.TEST:
        state["state"] = TEST_STATE + state["state"]

    try:
        url = await authorization_request(provider, **state, choose_account=choose_account)
    except IdentityError as e:
        logger.warning("Unable to start signing in with an identity provider", provider=provider.name, error=str(e))
        raise TinyPKIError(502, TinyPKIErrorReason.SIGN_IN_FAILED, f"{TinyPKIErrorReason.SIGN_IN_FAILED.value} {e}")

    enrollment.sign_in_state, enrollment.error = state, None
    enrollment.profile = enrollment.raw = None
    session.add(enrollment)
    session.commit()
    return url


def _check_invited_account(invitation: TinyInvitation, profile: Profile) -> None:
    username, email = (invitation.sign_in.get(k) for k in ("username", "email"))

    if (username and username.lower() != (profile.username or "").lower()) or (email and email.lower() != profile.email):
        account = profile.username or profile.email or profile.id
        raise TinyPKIError(403, TinyPKIErrorReason.ACCOUNT_REFUSED, f"{TinyPKIErrorReason.ACCOUNT_REFUSED.value}: {account}.")


def is_test_under_way(session: Session, state: str) -> bool:
    """Whether an administrator's test is waiting for this answer. Anybody can make up one that only looks like it."""
    waiting = session.exec(select(Enrollment.sign_in_state).where(
        Enrollment.kind == EnrollmentKind.TEST, Enrollment.expires_at > utc_now(), Enrollment.sign_in_state.is_not(None))).all()
    return any([hmac.compare_digest(s["state"].encode("utf-8"), state.encode("utf-8")) for s in waiting])


async def finish_sign_in(session: Session, enrollment: Enrollment, *, state: Optional[str], code: Optional[str],
                         error: Optional[str], issuer: Optional[str]) -> None:
    """Handles the browser's return from the identity provider. What went wrong is left in enrollment.error."""
    # requests with the same answer at the same time wait here until the first one has used it
    session.refresh(enrollment, with_for_update=True)
    expected = enrollment.sign_in_state

    if not expected or not hmac.compare_digest(expected["state"].encode("utf-8"), (state or "").encode("utf-8")):
        # Not an answer to what this browser asked for; the sign-in under way, if any, goes on. Unlocked at once: the panel's
        # requests keep their sessions until the event loop closes them, and the next one could be waiting in it for the lock.
        session.rollback()
        raise TinyPKIError(400, TinyPKIErrorReason.ENROLLMENT_EXPIRED)

    # every answer is used once
    enrollment.sign_in_state = None
    session.add(enrollment)
    session.commit()
    provider = session.get(IdentityProvider, enrollment.provider_name)

    try:
        if not provider:
            raise IdentityError(TinyPKIErrorReason.NO_SUCH_IDENTITY_PROVIDER.value)
        if error or not code:
            raise IdentityError(f"The provider answered: {(error or 'no authorization code')[:300]}.")
        if issuer and provider.issuer and issuer != provider.issuer:
            raise IdentityError("The answer came from another provider.")

        data = await fetch_user_data(provider, code=code, nonce=expected["nonce"], verifier=expected["verifier"])

        if enrollment.kind is EnrollmentKind.TEST:
            enrollment.raw = data

        profile = map_profile(provider, data)

        if enrollment.kind is not EnrollmentKind.TEST:
            check_not_blocked(find_account(session, profile))
        if enrollment.kind is EnrollmentKind.INVITATION:
            _check_invited_account(enrollment_invitation(session, enrollment), profile)

        enrollment.profile = profile.model_dump()
        logger.info("Signed in with an identity provider", provider=provider.name, purpose=enrollment.kind.value,
                    subject=profile.id, username=profile.username)
    except IdentityError as e:
        logger.warning("Signing in with an identity provider failed", provider=enrollment.provider_name, error=str(e))
        enrollment.error = str(e)
    except TinyPKIError as e:
        enrollment.error = e.message

    session.add(enrollment)
    session.commit()


# --- one-time codes ---

def _code_hash(enrollment: Enrollment, destination: str, code: str) -> str:
    return hmac.new(_CODE_KEY, f"{enrollment.id}\n{destination}\n{code}".encode("utf-8"), hashlib.sha256).hexdigest()


def _missing_steps(session: Session, enrollment: Enrollment) -> list[Step]:
    """All steps with codes that this enrollment may need."""
    if enrollment.kind is EnrollmentKind.INVITATION:
        steps = invitation_steps(enrollment, enrollment_invitation(session, enrollment))
        # first signing in: it may make a code unnecessary, and shows whether it's the right person at all
        return [] if any(s.provider for s in steps) else steps

    if not enrollment.profile:
        return []

    return [step for offer in self_service_offers(session, enrollment) for step in offer.steps]


def _find_step(session: Session, enrollment: Enrollment, step_id: str) -> str:
    for step in _missing_steps(session, enrollment):
        if step.id == step_id:
            return step.destination

    raise TinyPKIError(404, TinyPKIErrorReason.OBJECT_NOT_FOUND)


async def send_verification_code(session: Session, enrollment: Enrollment, step_id: str) -> None:
    destination, now = _find_step(session, enrollment, step_id), utc_now()

    # Counted for the destination, whoever asks: nobody should be flooded with messages, and every code is a chance to guess.
    # Requests at the same time wait here until the first one has stored its code.
    lock(session, f"code:{destination}")
    count, last = session.exec(select(func.count(), func.max(VerificationCode.created_at)).where(
        VerificationCode.destination == destination, VerificationCode.created_at > now - timedelta(days=1))).one()

    if last and now - last < CODE_INTERVAL:
        wait = int((CODE_INTERVAL - (now - last)).total_seconds()) + 1
        raise TinyPKIError(429, TinyPKIErrorReason.CODE_TOO_SOON, headers={"Retry-After": str(wait)})
    if count >= CODES_PER_DAY:
        raise TinyPKIError(429, TinyPKIErrorReason.CODE_LIMIT)

    code = f"{secrets.randbelow(1_000_000):06}"
    # only the newest code works
    session.exec(update(VerificationCode).where(
        VerificationCode.enrollment_id == enrollment.id, VerificationCode.destination == destination,
        VerificationCode.expires_at > now).values(expires_at=now))
    stored = VerificationCode(enrollment_id=enrollment.id, destination=destination, created_at=now,
                              code_hash=_code_hash(enrollment, destination, code), expires_at=now + CODE_LIFETIME)
    session.add(stored)
    session.commit()

    try:
        await send_code(destination, code, int(CODE_LIFETIME.total_seconds() // 60))
    except TinyPKIError:
        # it can be tried again at once
        session.delete(stored)
        session.commit()
        raise


def _burn_invitation(session: Session, invitation: TinyInvitation, now: datetime) -> None:
    """Too many wrong codes: nobody gets a certificate with this invitation any more."""
    invitation.status = InvitationStatus.EXCEPTION
    invitation.error_message = (f"{WRONG_CODES_LIMIT} wrong one-time codes were entered. If it wasn't the recipient, "
                                f"somebody else has the invitation code.")
    session.add(invitation)
    session.commit()
    logger.warning("Invitation failed after too many wrong one-time codes", invitation_id=invitation.id)

    if invitation.grants_role:
        # as when an invitation to the panel is deleted: the name doesn't stay registered without anybody to use it
        identities = invitation_identities(invitation.subject_alt_names)

        if identities:
            forget_unused_admin(session, identities[0], now)


def _block_account(session: Session, account: Account) -> None:
    """
    Too many wrong codes: the account gets no certificates until somebody unblocks it in the panel. The ones it has stay
    valid. They were obtained properly, and revoking them can't be undone.
    """
    account.blocked = True
    session.add(account)
    session.commit()
    cancel_pending(session, account.id)
    logger.warning("Account blocked after too many wrong one-time codes", account_id=account.id,
                   provider=account.provider_name, subject=account.subject, username=account.username)


def check_verification_code(session: Session, enrollment: Enrollment, step_id: str, code: str) -> None:
    destination, now = _find_step(session, enrollment, step_id), utc_now()
    invitation = account = None

    # Locked until this attempt is counted: requests at the same time, from any number of browsers, wait for each other here, so
    # they can't get more attempts than the limit together.
    if enrollment.kind is EnrollmentKind.INVITATION:
        invitation = session.exec(select(TinyInvitation).where(TinyInvitation.id == enrollment.invitation_id)
                                  .with_for_update().execution_options(populate_existing=True)).one()

        if invitation.status is not InvitationStatus.OPENED:
            # redeemed or failed while this request was waiting
            raise TinyPKIError(403, TinyPKIErrorReason.REDEEM_CODE_EXPIRED)
    else:
        account = lock_account(session, enrollment_profile(enrollment), enrollment.provider_name, now)

    # counting the attempt and reading the code is one operation, so that parallel requests don't get more attempts
    stored = session.exec(
        update(VerificationCode)
        .where(VerificationCode.enrollment_id == enrollment.id, VerificationCode.destination == destination,
               VerificationCode.expires_at > now, VerificationCode.attempts < CODE_ATTEMPTS)
        .values(attempts=VerificationCode.attempts + 1)
        .returning(VerificationCode.id, VerificationCode.code_hash, VerificationCode.attempts)).first()

    if not stored:
        # nothing was compared, so it's no attempt at guessing
        session.rollback()
        raise TinyPKIError(400, TinyPKIErrorReason.CODE_EXPIRED)

    if not hmac.compare_digest(stored.code_hash, _code_hash(enrollment, destination, code)):
        counted = invitation or account
        counted.wrong_codes += 1
        session.add(counted)

        # in the same transaction as the last attempt: whoever is waiting for the lock must find it burnt or blocked
        if invitation and invitation.wrong_codes >= WRONG_CODES_LIMIT:
            _burn_invitation(session, invitation, now)
            raise TinyPKIError(403, TinyPKIErrorReason.TOO_MANY_WRONG_CODES)
        if account and account.wrong_codes >= WRONG_CODES_LIMIT:
            _block_account(session, account)
            raise TinyPKIError(403, TinyPKIErrorReason.TOO_MANY_WRONG_CODES, "Too many wrong codes were entered. This account "
                               "can't get certificates until the administrator unblocks it.")

        session.commit()
        raise TinyPKIError(400, TinyPKIErrorReason.CODE_WRONG)

    if account and stored.attempts > 1:
        # Whoever received this code only mistyped it before, which mustn't add up over the years. Only wrong attempts at this
        # very code are forgiven: confirming one's own address gives no more attempts at guessing codes sent to others.
        account.wrong_codes = max(0, account.wrong_codes - (stored.attempts - 1))
        session.add(account)

    session.exec(update(VerificationCode).where(VerificationCode.id == stored.id).values(expires_at=now))
    session.refresh(enrollment)
    enrollment.verified = [*enrollment.verified, destination]
    session.add(enrollment)
    session.commit()


# --- the end ---

def complete_invitation(session: Session, enrollment: Enrollment) -> tuple[TinyInvitation, Optional[int]]:
    """The invitation to redeem and the id of the account that signed in."""
    invitation = enrollment_invitation(session, enrollment)

    if invitation_steps(enrollment, invitation):
        raise TinyPKIError(403, TinyPKIErrorReason.STEPS_MISSING)

    profile = enrollment_profile(enrollment)

    if not profile:
        return invitation, None

    return invitation, save_account(session, profile, enrollment.provider_name, utc_now()).id


async def complete_self_service(session: Session, enrollment: Enrollment, blueprint_name: str) -> TinyInvitation:
    """Creates the invitation that the account redeems right away."""
    profile = enrollment_profile(enrollment)
    found = [(b, s) for b, s in self_service_blueprints(session, enrollment.provider_name) if b.name == blueprint_name]

    if not profile or not found or not found[0][1].is_eligible(profile):
        raise TinyPKIError(403, TinyPKIErrorReason.NOT_ELIGIBLE)

    blueprint, settings = found[0]

    if self_service_steps(enrollment, settings):
        raise TinyPKIError(403, TinyPKIErrorReason.STEPS_MISSING)

    cn, sans = settings.names(profile)
    check_available(session, find_account(session, profile), blueprint.name, settings, cn, sans, utc_now())
    account_id = save_account(session, profile, enrollment.provider_name, utc_now()).id

    def before_adding() -> None:
        # Again, because time has passed since the check above. This time nobody else can do the same before the invitation has
        # been added, so two requests can't both find the last certificate or the name available. Whichever is second finds
        # the first one's invitation.
        lock(session, "names")
        # nor can the account be blocked in the meantime
        account = lock_account(session, profile, enrollment.provider_name, utc_now())
        cancel_pending(session, account_id, blueprint_name=blueprint_name, commit=False)
        check_available(session, account, blueprint_name, settings, cn, sans, utc_now())

    invitation, _ = await create_invitation(
        session, blueprint, blueprint.not_after, cn, sans, invitation_validity=SELF_SERVICE_VALIDITY,
        before_adding=before_adding, status=InvitationStatus.OPENED, account_id=account_id, self_service=True)
    logger.info("Certificate requested without an invitation", blueprint=blueprint_name, account_id=account_id,
                names=invitation_names(cn, sans))
    return invitation
