from datetime import datetime, timezone
from enum import Enum
from typing import List, Optional

from sqlalchemy import Index, text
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


class TinySetting(SQLModel, table=True):
    """Small pieces of state TinyPKI keeps for itself (pinned root fingerprint, bootstrap state)."""
    __tablename__ = "setting"

    key: str = Field(primary_key=True)
    value: dict = Field(sa_column=Column(JSON, nullable=False))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class TinyAdmin(SQLModel, table=True):
    """
    Identity allowed to use the TinyPKI panel and API. A client certificate matches when its CN, a DNS SAN or
    an e-mail SAN equals the identity (and the certificate passes the checks in app/internal/client_auth.py).
    """
    __tablename__ = "admin"

    identity: str = Field(primary_key=True)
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
    # its invitations are for administrators of the panel
    grants_admin: bool = Field(default=False, sa_column_kwargs={"server_default": "false"})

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

    # the invitation's identity (CN, or else the first SAN) became a panel administrator; what the blueprint said when
    # the invitation was created
    grants_admin: bool = Field(default=False, sa_column_kwargs={"server_default": "false"})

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
