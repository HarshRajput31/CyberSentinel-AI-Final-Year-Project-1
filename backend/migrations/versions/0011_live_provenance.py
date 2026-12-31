"""live-data provenance: events.data_classification + events.collector; platform_config

Revision ID: 0011
Revises: 0010
Create Date: 2026-12-31
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0011"
down_revision: str | None = "0010"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "events",
        sa.Column("data_classification", sa.String(16), nullable=False, server_default="synthetic"),
    )
    op.add_column("events", sa.Column("collector", sa.String(64), nullable=False, server_default=""))
    op.create_index("ix_events_data_classification", "events", ["data_classification"])

    op.create_table(
        "platform_config",
        sa.Column("key", sa.String(64), primary_key=True),
        sa.Column("value", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    # default monitoring mode = demo (never silently serve demo data as live)
    op.execute("INSERT INTO platform_config (key, value) VALUES ('monitoring_mode', '{\"mode\": \"demo\"}')")


def downgrade() -> None:
    op.drop_table("platform_config")
    op.drop_index("ix_events_data_classification", table_name="events")
    op.drop_column("events", "collector")
    op.drop_column("events", "data_classification")
