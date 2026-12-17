'''Add event query indexes for live retrieval and cursor pagination.

Revision ID: 6e0c4a119b72
Revises: 3d6f0a7e2c91
Create Date: 2026-12-17
'''

from collections.abc import Sequence

from alembic import op

revision: str = "6e0c4a119b72"
down_revision: str | Sequence[str] | None = "3d6f0a7e2c91"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_index("ix_events_ingested_id", "events", ["ingested_at_utc", "id"])
    op.create_index("ix_events_host_time_id", "events", ["host", "event_time_utc", "id"])
    op.create_index("ix_events_time_id", "events", ["event_time_utc", "id"])
    op.create_index("ix_alerts_last_seen_status", "alerts", ["last_seen_utc", "status"])
    op.create_index("ix_alerts_last_seen_severity", "alerts", ["last_seen_utc", "severity"])
    op.create_index("ix_cases_last_seen_status", "threat_cases", ["last_seen_utc", "status"])


def downgrade() -> None:
    op.drop_index("ix_cases_last_seen_status", table_name="threat_cases")
    op.drop_index("ix_alerts_last_seen_severity", table_name="alerts")
    op.drop_index("ix_alerts_last_seen_status", table_name="alerts")
    op.drop_index("ix_events_time_id", table_name="events")
    op.drop_index("ix_events_host_time_id", table_name="events")
    op.drop_index("ix_events_ingested_id", table_name="events")
