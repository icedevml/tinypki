"""provisioners whose certificates sign in to the panel

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-23

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = '0005'
down_revision: Union[str, Sequence[str], None] = '0004'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('tinyjwkprovisioner',
                  sa.Column('allows_sign_in', sa.Boolean(), server_default='false', nullable=False))
    # until now every registered provisioner did; keep it for TinyPKI's own one and the one TinyPKI was set up with
    op.execute("""
        UPDATE tinyjwkprovisioner SET allows_sign_in = true
        WHERE name = 'tinypki' OR name = (SELECT value->>'provisioner' FROM setting WHERE key = 'bootstrap')
    """)
    op.execute("""
        UPDATE tinyjwkprovisioner SET allows_sign_in = true
        WHERE is_default AND NOT EXISTS (SELECT 1 FROM tinyjwkprovisioner WHERE allows_sign_in)
    """)


def downgrade() -> None:
    op.drop_column('tinyjwkprovisioner', 'allows_sign_in')
