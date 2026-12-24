"""blueprints for administrators, durations with units

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-24

"""
import itertools
import math
import re
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = '0006'
down_revision: Union[str, Sequence[str], None] = '0005'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

COLUMNS = (('tinyblueprint', 'not_after_days', 'not_after'),
           ('tinyblueprint', 'invitation_validity_days', 'invitation_validity'),
           ('tinyinvitation', 'not_after_days', 'not_after'))

SECONDS = {'y': 365 * 86400, 'd': 86400, 'h': 3600, 'm': 60, 's': 1, 'ms': 1e-3, 'us': 1e-6, 'µs': 1e-6, 'ns': 1e-9}


def upgrade() -> None:
    for table, days, duration in COLUMNS:
        op.execute(f"ALTER TABLE {table} ALTER COLUMN {days} TYPE VARCHAR USING {days} || 'd'")
        op.alter_column(table, days, new_column_name=duration)

    op.add_column('tinyblueprint', sa.Column('grants_admin', sa.Boolean(), server_default='false', nullable=False))

    # Until now, every invitation said whether it's an administrator's. Which blueprints were meant for administrators
    # isn't known, so the existing ones stay for regular users and administrators get one of their own.
    conn = op.get_bind()
    names = set(conn.execute(sa.text("SELECT name FROM tinyblueprint")).scalars())
    provisioner = conn.execute(sa.text(
        "SELECT name FROM tinyjwkprovisioner WHERE allows_sign_in "
        "ORDER BY (name = 'tinypki') DESC, is_default DESC, registered_at, name LIMIT 1")).scalar()

    # without any blueprint, bootstrap hasn't run yet and will create it
    if names and provisioner:
        name = next(n for n in itertools.chain(['admin'], (f'admin-{i}' for i in itertools.count(2))) if n not in names)
        conn.execute(sa.text(
            "INSERT INTO tinyblueprint (name, provisioner_name, not_before, not_after, invitation_validity, "
            "key_algorithm, keygen_flow, subject_mode, grants_admin) VALUES (:name, :provisioner, '-1m', '365d', '7d', "
            "'ECDSA/P-384/SHA-384', 'CLIENT_SIDE', 'DEFAULT', true)"), {'name': name, 'provisioner': provisioner})


def downgrade() -> None:
    op.drop_column('tinyblueprint', 'grants_admin')
    conn = op.get_bind()

    for table, days, duration in COLUMNS:
        for value in conn.execute(sa.text(f"SELECT DISTINCT {duration} FROM {table}")).scalars().all():
            seconds = sum(float(n) * SECONDS[unit]
                          for n, unit in re.findall(r'(\d+\.?\d*|\.\d+)(ns|µs|us|ms|[ydhms])', value))
            # whole days only, rounded up
            conn.execute(sa.text(f"UPDATE {table} SET {duration} = :days WHERE {duration} = :value"),
                         {'days': str(max(1, math.ceil(seconds / 86400))), 'value': value})

        op.execute(f"ALTER TABLE {table} ALTER COLUMN {duration} TYPE INTEGER USING {duration}::integer")
        op.alter_column(table, duration, new_column_name=days)
