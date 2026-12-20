"""initial schema (TinyPKI 2.0)

Revision ID: 0001
Revises:
Create Date: 2026-12-20

"""
from typing import Sequence, Union

import sqlalchemy as sa
import sqlmodel
from alembic import op

revision: str = '0001'
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

STR = sqlmodel.sql.sqltypes.AutoString


def upgrade() -> None:
    # --- index of Step CA objects ---
    op.create_table(
        'certificate',
        sa.Column('serial_no', STR(), nullable=False),
        sa.Column('subject_name', STR(), nullable=True),
        sa.Column('subject_alt_names', sa.ARRAY(sa.String()), nullable=True),
        sa.Column('key_usage', sa.ARRAY(sa.String()), nullable=True),
        sa.Column('ext_key_usage', sa.ARRAY(sa.String()), nullable=True),
        sa.Column('issuer_name', STR(), nullable=False),
        sa.Column('fingerprint_sha256', STR(length=64), nullable=False),
        sa.Column('time_not_before', sa.DateTime(), nullable=False),
        sa.Column('time_not_after', sa.DateTime(), nullable=False),
        sa.Column('cert_pem', STR(), nullable=False),
        sa.Column('provisioner_id', STR(), nullable=True),
        sa.Column('provisioner_name', STR(), nullable=True),
        sa.Column('provisioner_type', STR(), nullable=True),
        sa.Column('issuance_data', sa.JSON(), nullable=True),
        sa.PrimaryKeyConstraint('serial_no'),
        sa.UniqueConstraint('fingerprint_sha256'),
    )
    op.create_index(op.f('ix_certificate_subject_name'), 'certificate', ['subject_name'])
    op.create_index(op.f('ix_certificate_subject_alt_names'), 'certificate', ['subject_alt_names'])
    op.create_index(op.f('ix_certificate_issuer_name'), 'certificate', ['issuer_name'])
    op.create_index(op.f('ix_certificate_time_not_before'), 'certificate', ['time_not_before'])
    op.create_index(op.f('ix_certificate_time_not_after'), 'certificate', ['time_not_after'])
    op.create_index(op.f('ix_certificate_provisioner_id'), 'certificate', ['provisioner_id'])
    op.create_index(op.f('ix_certificate_provisioner_name'), 'certificate', ['provisioner_name'])

    op.create_table(
        'revocation',
        sa.Column('serial_no', STR(), nullable=False),
        sa.Column('provisioner_id', STR(), nullable=False),
        sa.Column('reason_code', sa.Integer(), nullable=False),
        sa.Column('reason', STR(), nullable=False),
        sa.Column('revoked_at', sa.DateTime(), nullable=False),
        sa.Column('expires_at', sa.DateTime(), nullable=False),
        sa.Column('token_id', STR(), nullable=False),
        sa.Column('mtls', sa.Boolean(), nullable=False),
        sa.Column('acme', sa.Boolean(), nullable=False),
        sa.PrimaryKeyConstraint('serial_no'),
    )
    op.create_index(op.f('ix_revocation_provisioner_id'), 'revocation', ['provisioner_id'])
    op.create_index(op.f('ix_revocation_reason_code'), 'revocation', ['reason_code'])
    op.create_index(op.f('ix_revocation_revoked_at'), 'revocation', ['revoked_at'])
    op.create_index(op.f('ix_revocation_expires_at'), 'revocation', ['expires_at'])

    op.create_table(
        'index_error',
        sa.Column('source_table', STR(), nullable=False),
        sa.Column('source_key', STR(), nullable=False),
        sa.Column('error', STR(), nullable=False),
        sa.Column('first_seen_at', sa.DateTime(), nullable=False),
        sa.Column('last_seen_at', sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint('source_table', 'source_key'),
    )

    # --- TinyPKI's own state ---
    op.create_table(
        'tinyjwkprovisioner',
        sa.Column('name', STR(), nullable=False),
        sa.Column('provisioner_jwe', STR(), nullable=False),
        sa.Column('provisioner_jwe_kid', STR(), nullable=False),
        sa.Column('is_default', sa.Boolean(), nullable=False),
        sa.Column('registered_at', sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint('name'),
    )

    op.create_table(
        'tinyblueprint',
        sa.Column('name', STR(), nullable=False),
        sa.Column('provisioner_name', STR(), nullable=False),
        sa.Column('not_before', STR(), nullable=False),
        sa.Column('not_after_days', sa.Integer(), nullable=False),
        sa.Column('invitation_validity_days', sa.Integer(), nullable=False),
        sa.Column('key_algorithm', STR(), nullable=False),
        sa.Column('keygen_flow', sa.Enum('CLIENT_SIDE', 'SERVER_SIDE', name='keygenflow'), nullable=False),
        sa.Column('subject_mode', sa.Enum('DEFAULT', 'SIMPLE_DNS', 'SIMPLE_EMAIL', name='subjectmode'),
                  nullable=False),
        sa.ForeignKeyConstraint(['provisioner_name'], ['tinyjwkprovisioner.name']),
        sa.PrimaryKeyConstraint('name'),
    )
    op.create_index(op.f('ix_tinyblueprint_provisioner_name'), 'tinyblueprint', ['provisioner_name'])

    op.create_table(
        'tinyinvitation',
        sa.Column('id', sa.Integer(), autoincrement=True, nullable=False),
        sa.Column('submit_nonce', STR(), nullable=False),
        sa.Column('redeem_code_hash', STR(), nullable=False),
        sa.Column('blueprint_name', STR(), nullable=False),
        sa.Column('subject_common_name', STR(), nullable=True),
        sa.Column('subject_alt_names', sa.ARRAY(sa.String()), nullable=True),
        sa.Column('template_data', sa.JSON(), nullable=True),
        sa.Column('not_after_days', sa.Integer(), nullable=False),
        sa.Column('status', sa.Enum('CREATED', 'OPENED', 'LOCKED', 'EXCEPTION', 'ISSUED', 'DELETED',
                                    name='invitationstatus'), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('expires_at', sa.DateTime(), nullable=False),
        sa.Column('serial_no', STR(), nullable=True),
        sa.Column('keygen_flow', sa.Enum('CLIENT_SIDE', 'SERVER_SIDE', name='keygenflow', create_type=False),
                  nullable=True),
        sa.Column('error_message', STR(), nullable=True),
        sa.ForeignKeyConstraint(['blueprint_name'], ['tinyblueprint.name']),
        sa.PrimaryKeyConstraint('id'),
        sa.UniqueConstraint('redeem_code_hash'),
        sa.UniqueConstraint('serial_no'),
        sa.UniqueConstraint('submit_nonce'),
    )
    op.create_index(op.f('ix_tinyinvitation_blueprint_name'), 'tinyinvitation', ['blueprint_name'])
    op.create_index(op.f('ix_tinyinvitation_subject_alt_names'), 'tinyinvitation', ['subject_alt_names'])
    op.create_index(op.f('ix_tinyinvitation_subject_common_name'), 'tinyinvitation', ['subject_common_name'])


def downgrade() -> None:
    op.drop_table('tinyinvitation')
    op.drop_table('tinyblueprint')
    op.drop_table('tinyjwkprovisioner')
    op.drop_table('index_error')
    op.drop_table('revocation')
    op.drop_table('certificate')
    op.execute("DROP TYPE IF EXISTS invitationstatus")
    op.execute("DROP TYPE IF EXISTS subjectmode")
    op.execute("DROP TYPE IF EXISTS keygenflow")
