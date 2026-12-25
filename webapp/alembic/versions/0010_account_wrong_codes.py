"""wrong one-time codes are counted per account

Revision ID: 0010
Revises: 0009
Create Date: 2026-12-25

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = '0010'
down_revision: Union[str, Sequence[str], None] = '0009'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('account', sa.Column('wrong_codes', sa.Integer(), server_default='0', nullable=False))


def downgrade() -> None:
    op.drop_column('account', 'wrong_codes')
