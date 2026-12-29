"""digital twin schema: twin_employees, twin_assets, twin_admin_accounts,
twin_policies, twin_scenario_runs (SVC-TWIN / Phase 08)

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-29
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "twin_employees",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("emp_id", sa.String(32), nullable=False),
        sa.Column("first_name", sa.String(64), nullable=False, server_default=""),
        sa.Column("last_name", sa.String(64), nullable=False, server_default=""),
        sa.Column("username", sa.String(96), nullable=False),
        sa.Column("upn", sa.String(160), nullable=False, server_default=""),
        sa.Column("email", sa.String(160), nullable=False, server_default=""),
        sa.Column("department", sa.String(64), nullable=False, server_default=""),
        sa.Column("title", sa.String(96), nullable=False, server_default=""),
        sa.Column("workstation", sa.String(32), nullable=False, server_default=""),
        sa.Column("manager_id", sa.String(32), nullable=True),
        sa.Column("is_privileged", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.UniqueConstraint("emp_id", name="uq_twin_employees_emp_id"),
    )
    op.create_index("ix_twin_employees_emp_id", "twin_employees", ["emp_id"])
    op.create_index("ix_twin_employees_username", "twin_employees", ["username"])
    op.create_index("ix_twin_employees_email", "twin_employees", ["email"])
    op.create_index("ix_twin_employees_department", "twin_employees", ["department"])
    op.create_index("ix_twin_employees_workstation", "twin_employees", ["workstation"])

    op.create_table(
        "twin_assets",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("asset_id", sa.String(32), nullable=False),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("asset_type", sa.String(24), nullable=False),
        sa.Column("classification", sa.String(16), nullable=False),
        sa.Column("segment", sa.String(64), nullable=False, server_default=""),
        sa.Column("ip", sa.String(45), nullable=True),
        sa.Column("os_or_service", sa.String(128), nullable=False, server_default=""),
        sa.Column("owner_emp_id", sa.String(32), nullable=True),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.UniqueConstraint("asset_id", name="uq_twin_assets_asset_id"),
    )
    for col in ("asset_id", "name", "asset_type", "classification", "owner_emp_id"):
        op.create_index(f"ix_twin_assets_{col}", "twin_assets", [col])

    op.create_table(
        "twin_admin_accounts",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("sam", sa.String(64), nullable=False),
        sa.Column("upn", sa.String(160), nullable=False, server_default=""),
        sa.Column("scope", sa.String(32), nullable=False, server_default=""),
        sa.Column("owner_emp_id", sa.String(32), nullable=True),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.UniqueConstraint("sam", name="uq_twin_admin_accounts_sam"),
    )
    op.create_index("ix_twin_admin_accounts_sam", "twin_admin_accounts", ["sam"])

    op.create_table(
        "twin_policies",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("policy_id", sa.String(32), nullable=False),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("category", sa.String(32), nullable=False, server_default=""),
        sa.Column("statement", sa.Text(), nullable=False, server_default=""),
        sa.UniqueConstraint("policy_id", name="uq_twin_policies_policy_id"),
    )
    op.create_index("ix_twin_policies_policy_id", "twin_policies", ["policy_id"])
    op.create_index("ix_twin_policies_category", "twin_policies", ["category"])

    op.create_table(
        "twin_scenario_runs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("scenario_id", sa.String(32), nullable=False),
        sa.Column("scenario_name", sa.String(128), nullable=False, server_default=""),
        sa.Column("mode", sa.String(16), nullable=False, server_default="events"),
        sa.Column("event_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("alert_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("incident_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("event_ids", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("alert_ids", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("incident_ids", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("primary_incident_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("details", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["primary_incident_id"], ["incidents.id"], ondelete="SET NULL"),
    )
    op.create_index("ix_twin_scenario_runs_scenario_id", "twin_scenario_runs", ["scenario_id"])


def downgrade() -> None:
    op.drop_table("twin_scenario_runs")
    op.drop_table("twin_policies")
    op.drop_table("twin_admin_accounts")
    op.drop_table("twin_assets")
    op.drop_table("twin_employees")
