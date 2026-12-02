"""add certwatch_api_key to users

Revision ID: b2d3f4e5c6a7
Revises: a1c2e3f4b5d6
Create Date: 2026-12-02 16:40:00.000000

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = 'b2d3f4e5c6a7'
down_revision: str | None = 'a1c2e3f4b5d6'
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column('users', sa.Column('certwatch_api_key', sa.String(length=255), nullable=True))


def downgrade() -> None:
    op.drop_column('users', 'certwatch_api_key')