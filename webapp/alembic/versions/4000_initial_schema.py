"""initial schema (TinyPKI 4.0)

There are no migrations from versions 1 to 3. They had revisions 0001 to 0011, so the numbers start at 4000: Alembic then refuses
one of their databases, instead of taking it for this schema.

Revision ID: 4000
Revises:
Create Date: 2026-12-26

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = '4000'
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # --- index of Step CA objects ---
    op.create_table(
        'certificate',
        sa.Column('serial_no', sa.String(), primary_key=True),
        sa.Column('subject_name', sa.String()),
        sa.Column('subject_alt_names', sa.ARRAY(sa.String())),
        sa.Column('key_usage', sa.ARRAY(sa.String())),
        sa.Column('ext_key_usage', sa.ARRAY(sa.String())),
        sa.Column('issuer_name', sa.String(), nullable=False),
        sa.Column('fingerprint_sha256', sa.String(64), nullable=False),
        sa.Column('time_not_before', sa.DateTime(), nullable=False),
        sa.Column('time_not_after', sa.DateTime(), nullable=False),
        sa.Column('cert_pem', sa.String(), nullable=False),
        sa.Column('provisioner_id', sa.String()),
        sa.Column('provisioner_name', sa.String()),
        sa.Column('provisioner_type', sa.String()),
        sa.Column('issuance_data', sa.JSON()),
        sa.UniqueConstraint('fingerprint_sha256'),
    )

    for column in ('subject_name', 'subject_alt_names', 'issuer_name', 'time_not_before', 'time_not_after', 'provisioner_id',
                   'provisioner_name'):
        op.create_index(f'ix_certificate_{column}', 'certificate', [column])

    op.create_table(
        'revocation',
        sa.Column('serial_no', sa.String(), primary_key=True),
        sa.Column('provisioner_id', sa.String(), nullable=False),
        sa.Column('reason_code', sa.Integer(), nullable=False),
        sa.Column('reason', sa.String(), nullable=False),
        sa.Column('revoked_at', sa.DateTime(), nullable=False),
        sa.Column('expires_at', sa.DateTime(), nullable=False),
        sa.Column('token_id', sa.String(), nullable=False),
        sa.Column('mtls', sa.Boolean(), nullable=False),
        sa.Column('acme', sa.Boolean(), nullable=False),
    )

    for column in ('provisioner_id', 'reason_code', 'revoked_at', 'expires_at'):
        op.create_index(f'ix_revocation_{column}', 'revocation', [column])

    op.create_table(
        'index_error',
        sa.Column('source_table', sa.String(), primary_key=True),
        sa.Column('source_key', sa.String(), primary_key=True),
        sa.Column('error', sa.String(), nullable=False),
        sa.Column('first_seen_at', sa.DateTime(), nullable=False),
        sa.Column('last_seen_at', sa.DateTime(), nullable=False),
    )

    # --- TinyPKI's own state ---
    op.create_table(
        'setting',
        sa.Column('key', sa.String(), primary_key=True),
        sa.Column('value', sa.JSON(), nullable=False),
        sa.Column('updated_at', sa.DateTime(), nullable=False),
    )
    op.create_table(
        'admin',
        sa.Column('identity', sa.String(), primary_key=True),
        sa.Column('role', sa.String(16), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('created_by', sa.String()),
    )
    op.create_table(
        'tinyjwkprovisioner',
        sa.Column('name', sa.String(), primary_key=True),
        sa.Column('provisioner_jwe', sa.String(), nullable=False),
        sa.Column('provisioner_jwe_kid', sa.String(), nullable=False),
        sa.Column('is_default', sa.Boolean(), nullable=False),
        sa.Column('allows_sign_in', sa.Boolean(), server_default='false', nullable=False),
        sa.Column('registered_at', sa.DateTime(), nullable=False),
    )
    # at most one is the default
    op.create_index('uq_tinyjwkprovisioner_default', 'tinyjwkprovisioner', ['is_default'], unique=True,
                    postgresql_where=sa.text('is_default'))

    op.create_table(
        'tinyblueprint',
        sa.Column('name', sa.String(), primary_key=True),
        sa.Column('provisioner_name', sa.String(), sa.ForeignKey('tinyjwkprovisioner.name'), nullable=False),
        sa.Column('not_before', sa.String(), nullable=False),
        sa.Column('not_after', sa.String(), nullable=False),
        sa.Column('invitation_validity', sa.String(), nullable=False),
        sa.Column('key_algorithm', sa.String(), nullable=False),
        sa.Column('keygen_flow', sa.Enum('CLIENT_SIDE', 'SERVER_SIDE', name='keygenflow'), nullable=False),
        sa.Column('subject_mode', sa.Enum('DEFAULT', 'SIMPLE_DNS', 'SIMPLE_EMAIL', name='subjectmode'), nullable=False),
        sa.Column('grants_role', sa.String(16)),
        sa.Column('available_to_operators', sa.Boolean(), server_default='false', nullable=False),
        sa.Column('self_service', sa.JSON()),
    )
    op.create_index('ix_tinyblueprint_provisioner_name', 'tinyblueprint', ['provisioner_name'])

    op.create_table(
        'identityprovider',
        sa.Column('name', sa.String(), primary_key=True),
        sa.Column('kind', sa.String(16), nullable=False),
        sa.Column('client_id', sa.String(), nullable=False),
        sa.Column('client_secret_jwe', sa.String(), nullable=False),
        sa.Column('scopes', sa.String(), nullable=False),
        sa.Column('issuer', sa.String()),
        sa.Column('authorization_url', sa.String()),
        sa.Column('token_url', sa.String()),
        sa.Column('data_urls', sa.JSON(), nullable=False),
        sa.Column('mapping', sa.JSON(), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
    )
    op.create_table(
        'account',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('issuer', sa.String(), nullable=False),
        sa.Column('subject', sa.String(), nullable=False),
        sa.Column('provider_name', sa.String(), nullable=False),
        sa.Column('username', sa.String()),
        sa.Column('name', sa.String()),
        sa.Column('email', sa.String()),
        sa.Column('blocked', sa.Boolean(), server_default='false', nullable=False),
        # one-time codes
        sa.Column('wrong_codes', sa.Integer(), server_default='0', nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('last_sign_in_at', sa.DateTime(), nullable=False),
        sa.UniqueConstraint('issuer', 'subject', name='uq_account_issuer_subject'),
    )
    op.create_index('ix_account_provider_name', 'account', ['provider_name'])

    op.create_table(
        'tinyinvitation',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('submit_nonce', sa.String(), nullable=False),
        sa.Column('redeem_code_hash', sa.String(), nullable=False),
        sa.Column('blueprint_name', sa.String(), sa.ForeignKey('tinyblueprint.name'), nullable=False),
        sa.Column('subject_common_name', sa.String()),
        sa.Column('subject_alt_names', sa.ARRAY(sa.String())),
        sa.Column('template_data', sa.JSON()),
        sa.Column('not_after', sa.String(), nullable=False),
        sa.Column('grants_role', sa.String(16)),
        sa.Column('status', sa.Enum('CREATED', 'OPENED', 'LOCKED', 'EXCEPTION', 'ISSUED', 'DELETED', name='invitationstatus'),
                  nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('created_by', sa.String()),
        sa.Column('expires_at', sa.DateTime(), nullable=False),
        sa.Column('serial_no', sa.String()),
        # the type exists since tinyblueprint
        sa.Column('keygen_flow', postgresql.ENUM('CLIENT_SIDE', 'SERVER_SIDE', name='keygenflow', create_type=False)),
        sa.Column('error_message', sa.String()),
        sa.Column('verify_email', sa.String()),
        sa.Column('verify_phone', sa.String()),
        sa.Column('sign_in', sa.JSON()),
        sa.Column('self_service', sa.Boolean(), server_default='false', nullable=False),
        sa.Column('account_id', sa.Integer(), sa.ForeignKey('account.id')),
        # one-time codes
        sa.Column('wrong_codes', sa.Integer(), server_default='0', nullable=False),
        sa.UniqueConstraint('submit_nonce'),
        sa.UniqueConstraint('redeem_code_hash'),
        sa.UniqueConstraint('serial_no'),
    )

    for column in ('blueprint_name', 'subject_common_name', 'subject_alt_names', 'account_id'):
        op.create_index(f'ix_tinyinvitation_{column}', 'tinyinvitation', [column])

    op.create_table(
        'enrollment',
        sa.Column('id', sa.String(), primary_key=True),
        sa.Column('kind', sa.String(16), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('expires_at', sa.DateTime(), nullable=False),
        sa.Column('invitation_id', sa.Integer(), sa.ForeignKey('tinyinvitation.id')),
        sa.Column('provider_name', sa.String()),
        sa.Column('sign_in_state', sa.JSON()),
        sa.Column('error', sa.String()),
        sa.Column('profile', sa.JSON()),
        sa.Column('raw', sa.JSON()),
        sa.Column('verified', sa.ARRAY(sa.String()), nullable=False),
    )
    op.create_index('ix_enrollment_expires_at', 'enrollment', ['expires_at'])

    op.create_table(
        'verificationcode',
        sa.Column('id', sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column('enrollment_id', sa.String(), nullable=False),
        sa.Column('destination', sa.String(), nullable=False),
        sa.Column('code_hash', sa.String(), nullable=False),
        sa.Column('attempts', sa.Integer(), nullable=False),
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('expires_at', sa.DateTime(), nullable=False),
    )
    op.create_index('ix_verificationcode_enrollment_id', 'verificationcode', ['enrollment_id'])
    op.create_index('ix_verificationcode_destination', 'verificationcode', ['destination'])

    # --- services behind the reverse proxy ---
    op.create_table(
        'accessgroup',
        sa.Column('name', sa.String(), primary_key=True),
        sa.Column('rules', sa.JSON(), nullable=False),
    )
    op.create_table(
        'service',
        sa.Column('name', sa.String(), primary_key=True),
        sa.Column('hostname', sa.String(), nullable=False),
        sa.Column('upstream', sa.String(), nullable=False),
        sa.Column('upstream_host', sa.String()),
        sa.Column('upstream_ca', sa.String()),
        sa.Column('enabled', sa.Boolean(), nullable=False),
        sa.Column('send_identity', sa.Boolean(), nullable=False),
        sa.Column('foreign_requests', sa.Boolean(), server_default='false', nullable=False),
        sa.Column('collaborators', sa.JSON(), nullable=False),
        sa.Column('groups', sa.JSON(), nullable=False),
        sa.Column('provisioners', sa.JSON()),
        sa.UniqueConstraint('hostname', name='uq_service_hostname'),
    )


def downgrade() -> None:
    for table in ('service', 'accessgroup', 'verificationcode', 'enrollment', 'tinyinvitation', 'account', 'identityprovider',
                  'tinyblueprint', 'tinyjwkprovisioner', 'admin', 'setting', 'index_error', 'revocation', 'certificate'):
        op.drop_table(table)

    for enum in ('invitationstatus', 'subjectmode', 'keygenflow'):
        op.execute(f"DROP TYPE {enum}")
