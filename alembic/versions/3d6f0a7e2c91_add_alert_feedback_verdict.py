"""add persistent analyst alert verdicts

Revision ID: 3d6f0a7e2c91
Revises: 9a01b410ce22
Create Date: 2026-12-17
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "3d6f0a7e2c91"
down_revision: str | Sequence[str] | None = "9a01b410ce22"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "alerts",
        sa.Column("verdict", sa.String(32), nullable=False, server_default="unreviewed"),
    )
    op.create_index("ix_alerts_verdict", "alerts", ["verdict"])


def downgrade() -> None:
    op.drop_index("ix_alerts_verdict", table_name="alerts")
    op.drop_column("alerts", "verdict")
