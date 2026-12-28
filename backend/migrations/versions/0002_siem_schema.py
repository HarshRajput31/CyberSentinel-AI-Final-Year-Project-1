"""siem schema: events, detection_rules, alerts, incidents, case_notes (FR-010..013)

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-25
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # ---- events ----
    op.create_table(
        "events",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("event_time", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ingested_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("source_type", sa.String(32), nullable=False),
        sa.Column("category", sa.String(32), nullable=False),
        sa.Column("action", sa.String(128), nullable=False, server_default="unknown"),
        sa.Column("outcome", sa.String(16), nullable=False, server_default="unknown"),
        sa.Column("host", sa.String(255), nullable=True),
        sa.Column("user", sa.String(255), nullable=True),
        sa.Column("source_ip", sa.String(64), nullable=True),
        sa.Column("dest_ip", sa.String(64), nullable=True),
        sa.Column("dest_port", sa.Integer(), nullable=True),
        sa.Column("url", sa.Text(), nullable=True),
        sa.Column("domain", sa.String(255), nullable=True),
        sa.Column("process", sa.String(512), nullable=True),
        sa.Column("message", sa.Text(), nullable=False, server_default=""),
        sa.Column("labels", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("raw", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("dedup_hash", sa.String(64), nullable=False),
        sa.UniqueConstraint("dedup_hash", name="uq_events_dedup_hash"),
    )
    for col in ("event_time", "source_type", "category", "host", "user", "source_ip", "domain"):
        op.create_index(f"ix_events_{col}", "events", [col])

    # Generated full-text search vector + GIN index for fast event search.
    op.execute(
        """
        ALTER TABLE events ADD COLUMN search_vector tsvector
        GENERATED ALWAYS AS (
            to_tsvector('simple',
                coalesce(message,'') || ' ' || coalesce(host,'') || ' ' || coalesce("user",'') || ' ' ||
                coalesce(source_ip,'') || ' ' || coalesce(dest_ip,'') || ' ' || coalesce(url,'') || ' ' ||
                coalesce(domain,'') || ' ' || coalesce(process,'') || ' ' || coalesce(action,'')
            )
        ) STORED
        """
    )
    op.execute("CREATE INDEX ix_events_search_vector ON events USING GIN (search_vector)")

    # ---- detection_rules ----
    op.create_table(
        "detection_rules",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("rule_id", sa.String(128), nullable=False),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("source", sa.String(32), nullable=False, server_default="sigma-subset"),
        sa.Column("severity", sa.String(16), nullable=False, server_default="medium"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("attack_tactic", sa.String(64), nullable=True),
        sa.Column("attack_technique", sa.String(32), nullable=True),
        sa.Column("logsource", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("detection", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("false_positives", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("rule_id", name="uq_detection_rules_rule_id"),
    )
    op.create_index("ix_detection_rules_rule_id", "detection_rules", ["rule_id"])
    op.create_index("ix_detection_rules_attack_technique", "detection_rules", ["attack_technique"])

    # ---- incidents (sequence-backed human key) ----
    op.execute("CREATE SEQUENCE incident_seq START 1")
    op.create_table(
        "incidents",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("seq", sa.Integer(), nullable=False, server_default=sa.text("nextval('incident_seq')")),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("status", sa.String(24), nullable=False, server_default="open"),
        sa.Column("assignee_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("correlation_key", sa.String(255), nullable=True),
        sa.Column("attack_techniques", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("summary", sa.Text(), nullable=False, server_default=""),
        sa.Column("alert_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("opened_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["assignee_id"], ["users.id"], ondelete="SET NULL"),
        sa.UniqueConstraint("seq", name="uq_incidents_seq"),
    )
    op.create_index("ix_incidents_severity", "incidents", ["severity"])
    op.create_index("ix_incidents_status", "incidents", ["status"])
    op.create_index("ix_incidents_correlation_key", "incidents", ["correlation_key"])
    op.create_index("ix_incidents_assignee_id", "incidents", ["assignee_id"])

    # ---- alerts ----
    op.create_table(
        "alerts",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("rule_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("rule_slug", sa.String(128), nullable=False),
        sa.Column("event_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("status", sa.String(24), nullable=False, server_default="new"),
        sa.Column("attack_tactic", sa.String(64), nullable=True),
        sa.Column("attack_technique", sa.String(32), nullable=True),
        sa.Column("event_time", sa.DateTime(timezone=True), nullable=False),
        sa.Column("host", sa.String(255), nullable=True),
        sa.Column("user", sa.String(255), nullable=True),
        sa.Column("source_ip", sa.String(64), nullable=True),
        sa.Column("matched", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("dedup_key", sa.String(80), nullable=False),
        sa.Column("incident_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["rule_id"], ["detection_rules.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["event_id"], ["events.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="SET NULL"),
        sa.UniqueConstraint("dedup_key", name="uq_alerts_dedup_key"),
    )
    for col in ("rule_id", "rule_slug", "event_id", "severity", "status", "attack_technique",
                "event_time", "host", "user", "source_ip", "incident_id"):
        op.create_index(f"ix_alerts_{col}", "alerts", [col])

    # ---- false_positive_rules ----
    op.create_table(
        "false_positive_rules",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("rule_slug", sa.String(128), nullable=True),
        sa.Column("host", sa.String(255), nullable=True),
        sa.Column("user", sa.String(255), nullable=True),
        sa.Column("source_ip", sa.String(64), nullable=True),
        sa.Column("reason", sa.Text(), nullable=False, server_default=""),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_false_positive_rules_rule_slug", "false_positive_rules", ["rule_slug"])

    # ---- case_notes ----
    op.create_table(
        "case_notes",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("incident_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("author_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("author_label", sa.String(64), nullable=False, server_default="analyst"),
        sa.Column("body", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_case_notes_incident_id", "case_notes", ["incident_id"])
    op.create_index("ix_case_notes_created_at", "case_notes", ["created_at"])


def downgrade() -> None:
    op.drop_table("case_notes")
    op.drop_table("false_positive_rules")
    op.drop_table("alerts")
    op.drop_table("incidents")
    op.execute("DROP SEQUENCE IF EXISTS incident_seq")
    op.drop_table("detection_rules")
    op.execute("DROP INDEX IF EXISTS ix_events_search_vector")
    op.drop_table("events")
