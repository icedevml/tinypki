"""wrong one-time codes are counted per invitation

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-25

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = '0008'
down_revision: Union[str, Sequence[str], None] = '0007'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column('tinyinvitation', sa.Column('wrong_codes', sa.Integer(), server_default='0', nullable=False))


def downgrade() -> None:
    op.drop_column('tinyinvitation', 'wrong_codes')
