"""add_alert_case_report_lifecycle

Revision ID: 9a01b410ce22
Revises: 884b4df0886f
Create Date: 2026-12-17
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "9a01b410ce22"
down_revision: str | Sequence[str] | None = "884b4df0886f"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "alerts",
        sa.Column("alert_uid", sa.String(64), primary_key=True),
        sa.Column("rule_id", sa.String(128), nullable=False),
        sa.Column("title", sa.String(256), nullable=False),
        sa.Column("severity", sa.String(32), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("host", sa.String(128), nullable=False),
        sa.Column("first_seen_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("event_uids_json", sa.JSON(), nullable=False),
        sa.Column("tags_json", sa.JSON(), nullable=False),
        sa.Column("correlation", sa.Boolean(), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("created_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("history_json", sa.JSON(), nullable=False),
    )
    for name, table, columns in (
        ("ix_alerts_rule_id", "alerts", ["rule_id"]),
        ("ix_alerts_severity", "alerts", ["severity"]),
        ("ix_alerts_host", "alerts", ["host"]),
        ("ix_alerts_last_seen_utc", "alerts", ["last_seen_utc"]),
        ("ix_alerts_status", "alerts", ["status"]),
    ):
        op.create_index(name, table, columns)

    op.create_table(
        "threat_cases",
        sa.Column("case_id", sa.String(64), primary_key=True),
        sa.Column("host", sa.String(128), nullable=False),
        sa.Column("classification", sa.String(256), nullable=False),
        sa.Column("severity", sa.String(32), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("finding_ids_json", sa.JSON(), nullable=False),
        sa.Column("evidence_uids_json", sa.JSON(), nullable=False),
        sa.Column("notes_json", sa.JSON(), nullable=False),
        sa.Column("history_json", sa.JSON(), nullable=False),
        sa.Column("first_seen_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at_utc", sa.DateTime(timezone=True), nullable=False),
    )
    for name, table, columns in (
        ("ix_threat_cases_host", "threat_cases", ["host"]),
        ("ix_threat_cases_severity", "threat_cases", ["severity"]),
        ("ix_threat_cases_status", "threat_cases", ["status"]),
        ("ix_threat_cases_last_seen_utc", "threat_cases", ["last_seen_utc"]),
    ):
        op.create_index(name, table, columns)

    op.create_table(
        "reports",
        sa.Column("report_id", sa.String(64), primary_key=True),
        sa.Column("report_type", sa.String(32), nullable=False),
        sa.Column("title", sa.String(256), nullable=False),
        sa.Column("created_at_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("start_time_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("end_time_utc", sa.DateTime(timezone=True), nullable=False),
        sa.Column("payload_json", sa.JSON(), nullable=False),
    )
    op.create_index("ix_reports_report_type", "reports", ["report_type"])
    op.create_index("ix_reports_created_at_utc", "reports", ["created_at_utc"])


def downgrade() -> None:
    op.drop_table("reports")
    op.drop_table("threat_cases")
    op.drop_table("alerts")
