"""at most one default provisioner

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-23

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = '0004'
down_revision: Union[str, Sequence[str], None] = '0003'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

INDEX = 'uq_tinyjwkprovisioner_default'


def upgrade() -> None:
    # more than one default (two registrations at the same time): keep the one registered first
    op.execute("""
        UPDATE tinyjwkprovisioner SET is_default = false
        WHERE is_default AND name <> (
            SELECT name FROM tinyjwkprovisioner WHERE is_default ORDER BY registered_at, name LIMIT 1)
    """)
    # none (the default one was removed): TinyPKI's own provisioner, or else the one registered first
    op.execute("""
        UPDATE tinyjwkprovisioner SET is_default = true
        WHERE NOT EXISTS (SELECT 1 FROM tinyjwkprovisioner WHERE is_default)
          AND name = (SELECT name FROM tinyjwkprovisioner ORDER BY (name = 'tinypki') DESC, registered_at, name LIMIT 1)
    """)
    op.create_index(INDEX, 'tinyjwkprovisioner', ['is_default'], unique=True, postgresql_where=sa.text('is_default'))


def downgrade() -> None:
    op.drop_index(INDEX, table_name='tinyjwkprovisioner')
