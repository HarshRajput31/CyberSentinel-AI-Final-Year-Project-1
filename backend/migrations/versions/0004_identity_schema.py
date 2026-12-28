"""identity schema: identity_scan_runs, ad_users, ad_groups, identity_findings,
identity_remediation_items (L1 / Phase 05)

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-25
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # ---- identity_scan_runs ----
    op.create_table(
        "identity_scan_runs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("label", sa.String(64), nullable=False, server_default="scan"),
        sa.Column("domain_name", sa.String(128), nullable=False, server_default="CORP.LOCAL"),
        sa.Column("started_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("user_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("group_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("finding_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("findings_by_severity", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("posture_score", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("posture_grade", sa.String(2), nullable=False, server_default="F"),
        sa.Column("metrics", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
    )

    # ---- ad_users ----
    op.create_table(
        "ad_users",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("scan_run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("sam", sa.String(128), nullable=False),
        sa.Column("display_name", sa.String(255), nullable=False, server_default=""),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("groups", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("admin_count", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("privileged", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("pwd_last_set", sa.DateTime(timezone=True), nullable=True),
        sa.Column("pwd_never_expires", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("last_logon", sa.DateTime(timezone=True), nullable=True),
        sa.Column("is_service_account", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("spn", sa.String(255), nullable=True),
        sa.Column("risk_score", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("risk_band", sa.String(16), nullable=False, server_default="low"),
        sa.ForeignKeyConstraint(["scan_run_id"], ["identity_scan_runs.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_ad_users_scan_run_id", "ad_users", ["scan_run_id"])
    op.create_index("ix_ad_users_sam", "ad_users", ["sam"])
    op.create_index("ix_ad_users_privileged", "ad_users", ["privileged"])

    # ---- ad_groups ----
    op.create_table(
        "ad_groups",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("scan_run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(128), nullable=False),
        sa.Column("privileged", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("members", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("member_groups", postgresql.JSONB(), nullable=False, server_default=sa.text("'[]'::jsonb")),
        sa.Column("member_count", sa.Integer(), nullable=False, server_default="0"),
        sa.ForeignKeyConstraint(["scan_run_id"], ["identity_scan_runs.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_ad_groups_scan_run_id", "ad_groups", ["scan_run_id"])

    # ---- identity_findings ----
    op.create_table(
        "identity_findings",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("scan_run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("finding_type", sa.String(40), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("target", sa.String(512), nullable=False, server_default=""),
        sa.Column("recommendation", sa.Text(), nullable=False, server_default=""),
        sa.Column("attack_tactic", sa.String(64), nullable=False, server_default=""),
        sa.Column("attack_technique", sa.String(32), nullable=False, server_default=""),
        sa.Column("evidence", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("finding_key", sa.String(600), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["scan_run_id"], ["identity_scan_runs.id"], ondelete="CASCADE"),
    )
    for col in ("scan_run_id", "finding_type", "severity", "target", "finding_key"):
        op.create_index(f"ix_identity_findings_{col}", "identity_findings", [col])

    # ---- identity_remediation_items (cross-scan) ----
    op.create_table(
        "identity_remediation_items",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("finding_key", sa.String(600), nullable=False),
        sa.Column("finding_type", sa.String(40), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("target", sa.String(512), nullable=False, server_default=""),
        sa.Column("status", sa.String(24), nullable=False, server_default="open"),
        sa.Column("owner", sa.String(128), nullable=True),
        sa.Column("notes", sa.Text(), nullable=False, server_default=""),
        sa.Column("first_scan_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("last_seen_scan_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("resolved_scan_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("opened_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("finding_key", name="uq_identity_remediation_items_finding_key"),
    )
    op.create_index("ix_identity_remediation_items_finding_key", "identity_remediation_items", ["finding_key"])
    op.create_index("ix_identity_remediation_items_severity", "identity_remediation_items", ["severity"])
    op.create_index("ix_identity_remediation_items_status", "identity_remediation_items", ["status"])


def downgrade() -> None:
    op.drop_table("identity_remediation_items")
    op.drop_table("identity_findings")
    op.drop_table("ad_groups")
    op.drop_table("ad_users")
    op.drop_table("identity_scan_runs")
