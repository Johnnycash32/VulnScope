"""add integrations_json to users

Revision ID: c3e4f5a6b7c8
Revises: b2d3f4e5c6a7
Create Date: 2026-12-03 14:20:00.000000

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = 'c3e4f5a6b7c8'
down_revision: str | None = 'b2d3f4e5c6a7'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column('users', sa.Column('integrations_json', sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column('users', 'integrations_json')