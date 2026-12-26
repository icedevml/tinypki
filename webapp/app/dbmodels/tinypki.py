from datetime import datetime, timezone
from enum import Enum
from typing import List, Optional

from sqlalchemy import Enum as SAEnum, Index, UniqueConstraint, text
from sqlalchemy.orm import RelationshipProperty
from sqlmodel import Field, SQLModel, Column, JSON, ARRAY, String
from sqlmodel import Integer, Relationship

from .index import Certificate


class EnumWithCoerce(Enum):
    @classmethod
    def coerce(cls, item):
        if isinstance(item, cls):
            return item

        return cls[item]


class KeygenFlow(EnumWithCoerce):
    # the private key is generated on the client side using Web Crypto API
    CLIENT_SIDE = "CLIENT_SIDE"
    # the private key is generated on the server (less secure but more compatible)
    SERVER_SIDE = "SERVER_SIDE"


class SubjectMode(EnumWithCoerce):
    # user is asked to provide the CN and DNS SANS when creating an invitation
    DEFAULT = "DEFAULT"
    # only one SAN DNS is allowed and it's automatically copied to CN
    SIMPLE_DNS = "SIMPLE_DNS"
    # the same but with email
    SIMPLE_EMAIL = "SIMPLE_EMAIL"


class InvitationStatus(EnumWithCoerce):
    CREATED = "CREATED"
    OPENED = "OPENED"
    LOCKED = "LOCKED"
    EXCEPTION = "EXCEPTION"
    ISSUED = "ISSUED"
    DELETED = "DELETED"


class AdminRole(str, Enum):
    """What a panel user may do."""
    # everything, including Step CA's configuration
    ADMIN = "ADMIN"
    # everyday work: certificates and invitations (only endpoints marked with internal/access.py's operator_access)
    OPERATOR = "OPERATOR"


def _role_column(**kwargs) -> Column:
    return Column(SAEnum(AdminRole, native_enum=False, length=16), **kwargs)


class TinySetting(SQLModel, table=True):
    """Small pieces of state TinyPKI keeps for itself (pinned root fingerprint, bootstrap state)."""
    __tablename__ = "setting"

    key: str = Field(primary_key=True)
    value: dict = Field(sa_column=Column(JSON, nullable=False))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class TinyAdmin(SQLModel, table=True):
    """
    Identity allowed to use the TinyPKI panel and API. A client certificate matches when a DNS SAN or an
    e-mail SAN of it equals the identity (and the certificate passes the checks in app/internal/client_auth.py).
    """
    __tablename__ = "admin"

    identity: str = Field(primary_key=True)
    role: AdminRole = Field(sa_column=_role_column(nullable=False))
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    created_by: Optional[str] = Field(default=None, nullable=True)


class TinyJWKProvisioner(SQLModel, table=True):
    # at most one default provisioner
    __table_args__ = (
        Index("uq_tinyjwkprovisioner_default", "is_default", unique=True, postgresql_where=text("is_default")),
    )

    name: str = Field(primary_key=True)
    provisioner_jwe: str = Field()
    provisioner_jwe_kid: str = Field()
    is_default: bool = Field(default=False)
    # administrators can sign in to the panel with certificates issued through it
    allows_sign_in: bool = Field(default=False, sa_column_kwargs={"server_default": "false"})
    registered_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class TinyBlueprint(SQLModel, table=True):
    name: str = Field(primary_key=True)
    provisioner_name: str = Field(index=True, foreign_key="tinyjwkprovisioner.name")
    not_before: str = Field()
    # durations as in internal/duration.py, e.g. 365d
    not_after: str = Field()
    invitation_validity: str = Field()
    key_algorithm: str = Field()
    keygen_flow: KeygenFlow = Field()
    subject_mode: SubjectMode = Field()
    # its invitations are for users of the panel with this role
    grants_role: Optional[AdminRole] = Field(default=None, sa_column=_role_column(nullable=True))
    # operators can use it for invitations
    available_to_operators: bool = Field(default=False, sa_column_kwargs={"server_default": "false"})
    # who can get a certificate without an invitation, by signing in with an identity provider; the fields of
    # internal/self_service.py's SelfService
    self_service: Optional[dict] = Field(default=None, sa_column=Column(JSON(none_as_null=True), nullable=True))

    jwk_provisioner: Optional["TinyJWKProvisioner"] = Relationship()


class TinyInvitation(SQLModel, table=True):
    id: int = Field(sa_column=Column(Integer, primary_key=True, autoincrement=True))
    submit_nonce: str = Field(unique=True)

    redeem_code_hash: str = Field(unique=True)
    blueprint_name: str = Field(index=True, foreign_key="tinyblueprint.name")

    subject_common_name: Optional[str] = Field(index=True, nullable=True)
    subject_alt_names: List[str] = Field(sa_column=Column(ARRAY(String), index=True), default_factory=lambda: [])
    template_data: dict = Field(default_factory=dict, sa_column=Column(JSON))
    not_after: str = Field()

    status: InvitationStatus = Field()
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: datetime = Field()

    # the invitation's identity (its first DNS or e-mail SAN) became a panel user with this role; what the blueprint said
    # when the invitation was created. The user's current role is in TinyAdmin
    grants_role: Optional[AdminRole] = Field(default=None, sa_column=_role_column(nullable=True))
    created_by: Optional[str] = Field(default=None, nullable=True)

    # what the recipient has to prove besides having the code: that they can read messages sent to these, and that they
    # can sign in with an identity provider ({"provider", "field", "value"}, see internal/enrollment.py)
    verify_email: Optional[str] = Field(default=None, nullable=True)
    verify_phone: Optional[str] = Field(default=None, nullable=True)
    sign_in: Optional[dict] = Field(default=None, sa_column=Column(JSON(none_as_null=True), nullable=True))

    # one-time codes (e-mail, SMS) that were entered wrong, in all browsers and for all codes that were sent; the
    # invitation fails at internal/enrollment.py's WRONG_CODES_LIMIT
    wrong_codes: int = Field(default=0, sa_column_kwargs={"server_default": "0"})

    # who redeemed it, if they signed in with an identity provider
    account_id: Optional[int] = Field(default=None, nullable=True, index=True, foreign_key="account.id")
    # there was no invitation: the account got the certificate on its own, and this is only the record of it
    self_service: bool = Field(default=False, sa_column_kwargs={"server_default": "false"})

    serial_no: Optional[str] = Field(unique=True, nullable=True, default=None)
    keygen_flow: Optional[KeygenFlow] = Field(nullable=True)
    error_message: Optional[str] = Field(nullable=True, default=None)

    blueprint: Optional["TinyBlueprint"] = Relationship()
    certificate: Optional["Certificate"] = Relationship(
        sa_relationship=RelationshipProperty(
            "Certificate",
            back_populates="tiny_invitation",
            primaryjoin="TinyInvitation.serial_no == Certificate.serial_no",
            foreign_keys="[TinyInvitation.serial_no]",
            uselist=False)
    )


class ProviderKind(str, Enum):
    # OpenID Connect: endpoints are discovered, the user's data comes in a signed ID token
    OIDC = "OIDC"
    # plain OAuth 2.0: endpoints are configured, the user's data is read from the provider's API
    OAUTH2 = "OAUTH2"


class IdentityProvider(SQLModel, table=True):
    """An external service that collaborators can sign in with to get a certificate (never to use the panel)."""
    __tablename__ = "identityprovider"

    name: str = Field(primary_key=True)
    kind: ProviderKind = Field(sa_column=Column(SAEnum(ProviderKind, native_enum=False, length=16), nullable=False))
    client_id: str = Field()
    client_secret_jwe: str = Field()
    scopes: str = Field()
    # OIDC
    issuer: Optional[str] = Field(default=None, nullable=True)
    # OAUTH2; the user's data is {name: response} of every data URL
    authorization_url: Optional[str] = Field(default=None, nullable=True)
    token_url: Optional[str] = Field(default=None, nullable=True)
    data_urls: dict = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    # attribute -> JMESPath expression; see internal/identity.py
    mapping: dict = Field(default_factory=dict, sa_column=Column(JSON, nullable=False))
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class Account(SQLModel, table=True):
    """Somebody who signed in with an identity provider, and got a certificate or entered a one-time code."""
    __tablename__ = "account"
    __table_args__ = (UniqueConstraint("issuer", "subject", name="uq_account_issuer_subject"),)

    id: int = Field(sa_column=Column(Integer, primary_key=True, autoincrement=True))
    # What identifies the account. Names and e-mail addresses don't: they can change hands. The issuer is a URL and not
    # the provider's name, which may be given to another service one day.
    issuer: str = Field()
    subject: str = Field()

    # as of the last sign-in, to be shown
    provider_name: str = Field(index=True)
    username: Optional[str] = Field(default=None, nullable=True)
    name: Optional[str] = Field(default=None, nullable=True)
    email: Optional[str] = Field(default=None, nullable=True)

    # can't get certificates any more
    blocked: bool = Field(default=False, sa_column_kwargs={"server_default": "false"})
    # one-time codes entered in the self-service; too many block the account (internal/enrollment.py)
    wrong_codes: int = Field(default=0, sa_column_kwargs={"server_default": "0"})
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    last_sign_in_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class EnrollmentKind(str, Enum):
    # redeeming an invitation that needs more than its code
    INVITATION = "INVITATION"
    # getting a certificate by signing in with an identity provider
    SELF_SERVICE = "SELF_SERVICE"
    # an administrator tries an identity provider's settings out; gives no certificate
    TEST = "TEST"


class Enrollment(SQLModel, table=True):
    """
    What one browser has proven so far on its way to a certificate. The browser has a random token in a cookie, which
    is stored here only as a hash. Lives for minutes; see internal/enrollment.py.
    """
    __tablename__ = "enrollment"

    id: str = Field(primary_key=True)
    kind: EnrollmentKind = Field(sa_column=Column(SAEnum(EnrollmentKind, native_enum=False, length=16), nullable=False))
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: datetime = Field(index=True)

    invitation_id: Optional[int] = Field(default=None, nullable=True, foreign_key="tinyinvitation.id")
    provider_name: Optional[str] = Field(default=None, nullable=True)
    # of the sign-in that is under way: {"state", "nonce", "verifier"}
    sign_in_state: Optional[dict] = Field(default=None, sa_column=Column(JSON(none_as_null=True), nullable=True))
    # why the last sign-in failed
    error: Optional[str] = Field(default=None, nullable=True)

    # who signed in: internal/identity.py's Profile
    profile: Optional[dict] = Field(default=None, sa_column=Column(JSON(none_as_null=True), nullable=True))
    # only for TEST: what the provider sent
    raw: Optional[dict] = Field(default=None, sa_column=Column(JSON(none_as_null=True), nullable=True))
    # destinations of the codes that were entered correctly
    verified: List[str] = Field(default_factory=list, sa_column=Column(ARRAY(String), nullable=False))


class VerificationCode(SQLModel, table=True):
    """A one-time code sent by e-mail or SMS. Kept for a day, to limit how many are sent to one destination."""
    __tablename__ = "verificationcode"

    id: int = Field(sa_column=Column(Integer, primary_key=True, autoincrement=True))
    enrollment_id: str = Field(index=True)
    destination: str = Field(index=True)
    code_hash: str = Field()
    attempts: int = Field(default=0)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    expires_at: datetime = Field()


class AccessGroup(SQLModel, table=True):
    """Collaborators who can use the services that name the group: whoever's certificate meets one of the rules."""
    __tablename__ = "accessgroup"

    name: str = Field(primary_key=True)
    # internal/gateway.py's Rule
    rules: List[dict] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))


class Service(SQLModel, table=True):
    """Something that the reverse proxy publishes for holders of certificates; see internal/gateway.py."""
    __tablename__ = "service"
    __table_args__ = (UniqueConstraint("hostname", name="uq_service_hostname"),)

    name: str = Field(primary_key=True)
    hostname: str = Field()
    # http://host:port or https://host:port
    upstream: str = Field()
    # the Host header that the upstream gets; None: the service's hostname
    upstream_host: Optional[str] = Field(default=None, nullable=True)
    # PEM; for https, instead of the CAs that the reverse proxy's system trusts
    upstream_ca: Optional[str] = Field(default=None, nullable=True)
    enabled: bool = Field(default=True)
    # tell the upstream who it is, in Remote-... headers
    send_identity: bool = Field(default=False)
    # let other websites change something in it through the browser of somebody with access
    foreign_requests: bool = Field(default=False)

    # who can use it: normalized identities, and names of access groups. Nobody else
    collaborators: List[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    groups: List[str] = Field(default_factory=list, sa_column=Column(JSON, nullable=False))
    # whose certificates count at all; None: provisioners allowed for signing in to the panel
    provisioners: Optional[List[str]] = Field(default=None, sa_column=Column(JSON(none_as_null=True), nullable=True))
