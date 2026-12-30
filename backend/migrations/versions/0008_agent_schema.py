"""agent findings schema: agent_findings (A4 SOC agent / Phase 09)

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-30
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "agent_findings",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("agent_id", sa.String(8), nullable=False),
        sa.Column("item_type", sa.String(24), nullable=False, server_default="alert"),
        sa.Column("item_ref", sa.String(64), nullable=False),
        sa.Column("alert_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("incident_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("verdict", sa.String(16), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False, server_default="0"),
        sa.Column("suggested_severity", sa.String(16), nullable=False, server_default="info"),
        sa.Column("features", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("rationale", sa.Text(), nullable=False, server_default=""),
        sa.Column("recommended_action", sa.Text(), nullable=False, server_default=""),
        sa.Column("evidence", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("model_meta", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["alert_id"], ["alerts.id"], ondelete="SET NULL"),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="SET NULL"),
    )
    op.create_index("ix_agent_findings_agent_id", "agent_findings", ["agent_id"])
    op.create_index("ix_agent_findings_item_ref", "agent_findings", ["item_ref"])
    op.create_index("ix_agent_findings_alert_id", "agent_findings", ["alert_id"])
    op.create_index("ix_agent_findings_incident_id", "agent_findings", ["incident_id"])
    op.create_index("ix_agent_findings_verdict", "agent_findings", ["verdict"])


def downgrade() -> None:
    op.drop_table("agent_findings")
