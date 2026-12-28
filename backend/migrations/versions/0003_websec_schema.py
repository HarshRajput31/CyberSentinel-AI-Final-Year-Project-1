"""websec schema: web_scan_runs, http_transactions, web_api_endpoints,
web_findings, web_masking_results, web_remediation_items (L2 / Phase 04)

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-25
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # ---- web_scan_runs ----
    op.create_table(
        "web_scan_runs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("label", sa.String(64), nullable=False, server_default="scan"),
        sa.Column("profile_name", sa.String(128), nullable=False, server_default="synthetic-app"),
        sa.Column("started_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("transaction_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("endpoint_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("finding_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("findings_by_severity", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("posture_score", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("posture_grade", sa.String(2), nullable=False, server_default="F"),
        sa.Column("metrics", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
    )

    # ---- http_transactions ----
    op.create_table(
        "http_transactions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("scan_run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("event_time", sa.DateTime(timezone=True), nullable=False),
        sa.Column("method", sa.String(8), nullable=False, server_default="GET"),
        sa.Column("path", sa.Text(), nullable=False, server_default="/"),
        sa.Column("endpoint", sa.String(512), nullable=False, server_default="/"),
        sa.Column("status", sa.Integer(), nullable=False, server_default="200"),
        sa.Column("src_ip", sa.String(64), nullable=True),
        sa.Column("user", sa.String(255), nullable=True),
        sa.Column("req_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("resp_bytes", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("duration_ms", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("waf_decision", sa.String(16), nullable=True),
        sa.Column("waf_rule", sa.String(64), nullable=True),
        sa.Column("attack_type", sa.String(64), nullable=True),
        sa.Column("is_attack", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("req_headers", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("resp_headers", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.ForeignKeyConstraint(["scan_run_id"], ["web_scan_runs.id"], ondelete="CASCADE"),
    )
    for col in ("scan_run_id", "event_time", "endpoint", "status", "src_ip", "waf_decision"):
        op.create_index(f"ix_http_transactions_{col}", "http_transactions", [col])

    # ---- web_api_endpoints ----
    op.create_table(
        "web_api_endpoints",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("scan_run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("method", sa.String(8), nullable=False, server_default="GET"),
        sa.Column("path", sa.String(512), nullable=False, server_default="/"),
        sa.Column("auth_required", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("sensitive", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("hits", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("error_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("statuses", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["scan_run_id"], ["web_scan_runs.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_web_api_endpoints_scan_run_id", "web_api_endpoints", ["scan_run_id"])

    # ---- web_findings ----
    op.create_table(
        "web_findings",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("scan_run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("finding_type", sa.String(32), nullable=False),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("description", sa.Text(), nullable=False, server_default=""),
        sa.Column("target", sa.String(512), nullable=False, server_default=""),
        sa.Column("url", sa.Text(), nullable=True),
        sa.Column("recommendation", sa.Text(), nullable=False, server_default=""),
        sa.Column("owasp", sa.String(64), nullable=False, server_default=""),
        sa.Column("evidence", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("finding_key", sa.String(600), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["scan_run_id"], ["web_scan_runs.id"], ondelete="CASCADE"),
    )
    for col in ("scan_run_id", "finding_type", "severity", "target", "finding_key"):
        op.create_index(f"ix_web_findings_{col}", "web_findings", [col])

    # ---- web_masking_results ----
    op.create_table(
        "web_masking_results",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("scan_run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("case_id", sa.String(64), nullable=False),
        sa.Column("field", sa.String(32), nullable=False),
        sa.Column("should_mask", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("leaked", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("masked_present", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("passed", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.ForeignKeyConstraint(["scan_run_id"], ["web_scan_runs.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_web_masking_results_scan_run_id", "web_masking_results", ["scan_run_id"])
    op.create_index("ix_web_masking_results_passed", "web_masking_results", ["passed"])

    # ---- web_remediation_items (cross-scan) ----
    op.create_table(
        "web_remediation_items",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("finding_key", sa.String(600), nullable=False),
        sa.Column("finding_type", sa.String(32), nullable=False),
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
        sa.UniqueConstraint("finding_key", name="uq_web_remediation_items_finding_key"),
    )
    op.create_index("ix_web_remediation_items_finding_key", "web_remediation_items", ["finding_key"])
    op.create_index("ix_web_remediation_items_severity", "web_remediation_items", ["severity"])
    op.create_index("ix_web_remediation_items_status", "web_remediation_items", ["status"])


def downgrade() -> None:
    op.drop_table("web_remediation_items")
    op.drop_table("web_masking_results")
    op.drop_table("web_findings")
    op.drop_table("web_api_endpoints")
    op.drop_table("http_transactions")
    op.drop_table("web_scan_runs")
