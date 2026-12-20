"""
Read-only index of objects stored by Step CA.

Everything in these tables is derived from the Step CA database and can be dropped and rebuilt
at any time (see app/indexer.py).
"""
from datetime import datetime
from typing import List, Optional

from sqlalchemy.orm import RelationshipProperty
from sqlmodel import Field, SQLModel, Column, JSON, ARRAY, String, Relationship


class Revocation(SQLModel, table=True):
    __tablename__ = "revocation"

    serial_no: str = Field(primary_key=True)

    provisioner_id: str = Field(index=True)
    reason_code: int = Field(index=True)
    reason: str = Field()
    revoked_at: datetime = Field(index=True)
    expires_at: datetime = Field(index=True)
    token_id: str = Field()
    mtls: bool = Field()
    acme: bool = Field()

    certificate: Optional["Certificate"] = Relationship(
        sa_relationship=RelationshipProperty(
            "Certificate",
            back_populates="revocation",
            primaryjoin="Revocation.serial_no == Certificate.serial_no",
            foreign_keys="[Revocation.serial_no]",
            uselist=False)
    )


class Certificate(SQLModel, table=True):
    __tablename__ = "certificate"

    serial_no: str = Field(
        primary_key=True,
        schema_extra={"examples": ["126642438540059140742215468660770163299"]}
    )

    subject_name: Optional[str] = Field(
        index=True,
        schema_extra={"examples": ["CN=janusz@example.com"]}
    )
    subject_alt_names: Optional[List[str]] = Field(
        sa_column=Column(ARRAY(String), index=True, nullable=True),
        default=None,
        schema_extra={"examples": [["email:janusz@example.com"]]}
    )
    key_usage: Optional[List[str]] = Field(
        sa_column=Column(ARRAY(String), nullable=True),
        default=None,
        schema_extra={"examples": [["digitalSignature"]]}
    )
    ext_key_usage: Optional[List[str]] = Field(
        sa_column=Column(ARRAY(String), nullable=True),
        default=None,
        schema_extra={"examples": [["serverAuth", "clientAuth"]]}
    )
    issuer_name: str = Field(
        index=True,
        schema_extra={"examples": ["CN=Smallstep Intermediate CA,O=Smallstep"]}
    )
    fingerprint_sha256: str = Field(
        unique=True,
        max_length=64,
        schema_extra={"examples": ["e394e938cd6d6ba2a88eb680fafccc364381c143e90e1d7ba2b8ef713d9937a5"]}
    )
    time_not_before: datetime = Field(
        index=True,
        schema_extra={"examples": ["2026-02-26T14:43:14"]}
    )
    time_not_after: datetime = Field(
        index=True,
        schema_extra={"examples": ["2026-02-27T14:43:14"]}
    )
    cert_pem: str = Field(
        schema_extra={"examples": ["-----BEGIN CERTIFICATE-----\nMIICMjCCAdigAwIBAgIQX0ZyS0w3R6ZLP3eC38dKYzAKBggqhkjOPQQDAjA4MRIw\n...\n-----END CERTIFICATE-----\n"]}
    )

    # from Step CA's x509_certs_data table; empty when Step CA did not record it (e.g. some renewals)
    provisioner_id: Optional[str] = Field(default=None, index=True, nullable=True)
    provisioner_name: Optional[str] = Field(default=None, index=True, nullable=True,
                                            schema_extra={"examples": ["tinypki"]})
    provisioner_type: Optional[str] = Field(default=None, nullable=True, schema_extra={"examples": ["JWK"]})
    issuance_data: Optional[dict] = Field(default=None, sa_column=Column(JSON, nullable=True))

    revocation: Optional[Revocation] = Relationship(
        sa_relationship=RelationshipProperty(
            "Revocation",
            back_populates="certificate",
            primaryjoin="Certificate.serial_no == Revocation.serial_no",
            foreign_keys="[Revocation.serial_no]",
            uselist=False)
    )
    tiny_invitation: Optional["TinyInvitation"] = Relationship(
        sa_relationship=RelationshipProperty(
            "TinyInvitation",
            back_populates="certificate",
            primaryjoin="Certificate.serial_no == TinyInvitation.serial_no",
            foreign_keys="[TinyInvitation.serial_no]",
            uselist=False)
    )


class IndexErrorEntry(SQLModel, table=True):
    """Rows from the Step CA database that could not be indexed."""
    __tablename__ = "index_error"

    source_table: str = Field(primary_key=True)
    source_key: str = Field(primary_key=True)
    error: str = Field()
    first_seen_at: datetime = Field()
    last_seen_at: datetime = Field()
