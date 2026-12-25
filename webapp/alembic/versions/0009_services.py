"""services behind the reverse proxy, and groups of people who can use them

Revision ID: 0009
Revises: 0008
Create Date: 2026-12-25

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = '0009'
down_revision: Union[str, Sequence[str], None] = '0008'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        'accessgroup',
        sa.Column('name', sa.String(), nullable=False),
        sa.Column('rules', sa.JSON(), nullable=False),
        sa.PrimaryKeyConstraint('name'),
    )
    op.create_table(
        'service',
        sa.Column('name', sa.String(), nullable=False),
        sa.Column('hostname', sa.String(), nullable=False),
        sa.Column('upstream', sa.String(), nullable=False),
        sa.Column('upstream_host', sa.String(), nullable=True),
        sa.Column('upstream_ca', sa.String(), nullable=True),
        sa.Column('enabled', sa.Boolean(), nullable=False),
        sa.Column('send_identity', sa.Boolean(), nullable=False),
        sa.Column('people', sa.JSON(), nullable=False),
        sa.Column('groups', sa.JSON(), nullable=False),
        sa.Column('provisioners', sa.JSON(), nullable=True),
        sa.PrimaryKeyConstraint('name'),
        sa.UniqueConstraint('hostname', name='uq_service_hostname'),
    )


def downgrade() -> None:
    op.drop_table('service')
    op.drop_table('accessgroup')
