"""roles of panel users, identity providers, verification of invited people

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-24

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = '0007'
down_revision: Union[str, Sequence[str], None] = '0006'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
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
        sa.Column('created_at', sa.DateTime(), nullable=False),
        sa.Column('last_sign_in_at', sa.DateTime(), nullable=False),
        sa.UniqueConstraint('issuer', 'subject', name='uq_account_issuer_subject'),
    )
    op.create_index('ix_account_provider_name', 'account', ['provider_name'])

    # everybody who could sign in so far was a full administrator
    op.add_column('admin', sa.Column('role', sa.String(16), server_default='ADMIN', nullable=False))
    op.alter_column('admin', 'role', server_default=None)

    for table in ('tinyblueprint', 'tinyinvitation'):
        op.add_column(table, sa.Column('grants_role', sa.String(16)))
        op.execute(f"UPDATE {table} SET grants_role = 'ADMIN' WHERE grants_admin")
        op.drop_column(table, 'grants_admin')

    op.add_column('tinyblueprint', sa.Column('available_to_operators', sa.Boolean(), server_default='false', nullable=False))
    op.add_column('tinyblueprint', sa.Column('self_service', sa.JSON()))

    op.add_column('tinyinvitation', sa.Column('created_by', sa.String()))
    op.add_column('tinyinvitation', sa.Column('verify_email', sa.String()))
    op.add_column('tinyinvitation', sa.Column('verify_phone', sa.String()))
    op.add_column('tinyinvitation', sa.Column('sign_in', sa.JSON()))
    op.add_column('tinyinvitation', sa.Column('self_service', sa.Boolean(), server_default='false', nullable=False))
    op.add_column('tinyinvitation', sa.Column('account_id', sa.Integer()))
    op.create_foreign_key('tinyinvitation_account_id_fkey', 'tinyinvitation', 'account', ['account_id'], ['id'])
    op.create_index('ix_tinyinvitation_account_id', 'tinyinvitation', ['account_id'])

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


def downgrade() -> None:
    op.drop_table('verificationcode')
    op.drop_table('enrollment')

    # the earlier version knows neither operators nor what an invitation requires besides its code: nobody may get more
    # than they were given
    op.execute("DELETE FROM admin WHERE role <> 'ADMIN'")
    op.execute("UPDATE tinyinvitation SET status = 'DELETED' WHERE status IN ('CREATED', 'OPENED') AND ("
               "grants_role = 'OPERATOR' OR self_service OR verify_email IS NOT NULL OR verify_phone IS NOT NULL "
               "OR sign_in IS NOT NULL)")

    op.drop_index('ix_tinyinvitation_account_id', 'tinyinvitation')
    op.drop_constraint('tinyinvitation_account_id_fkey', 'tinyinvitation', type_='foreignkey')

    for column in ('account_id', 'self_service', 'sign_in', 'verify_phone', 'verify_email', 'created_by'):
        op.drop_column('tinyinvitation', column)

    op.drop_column('tinyblueprint', 'self_service')
    op.drop_column('tinyblueprint', 'available_to_operators')

    for table in ('tinyblueprint', 'tinyinvitation'):
        op.add_column(table, sa.Column('grants_admin', sa.Boolean(), server_default='false', nullable=False))
        op.execute(f"UPDATE {table} SET grants_admin = true WHERE grants_role = 'ADMIN'")
        op.drop_column(table, 'grants_role')

    op.drop_column('admin', 'role')
    op.drop_table('account')
    op.drop_table('identityprovider')
