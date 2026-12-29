"""phishing schema: phish_scan_runs, phish_messages, phish_model_versions,
phish_findings, phish_remediation_items (L4 / Phase 06)

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-29
"""
from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # ---- phish_scan_runs ----
    op.create_table(
        "phish_scan_runs",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("label", sa.String(64), nullable=False, server_default="scan"),
        sa.Column("dataset_name", sa.String(128), nullable=False, server_default=""),
        sa.Column("started_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("message_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("train_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("test_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("finding_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("findings_by_severity", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("best_model", sa.String(32), nullable=False, server_default=""),
        sa.Column("posture_score", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("posture_grade", sa.String(2), nullable=False, server_default="F"),
        sa.Column("metrics", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
    )

    # ---- phish_messages ----
    op.create_table(
        "phish_messages",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("scan_run_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("msg_id", sa.String(64), nullable=False),
        sa.Column("label_true", sa.String(16), nullable=False),
        sa.Column("label_pred", sa.String(16), nullable=False),
        sa.Column("score", sa.Float(), nullable=False, server_default="0"),
        sa.Column("subject", sa.String(512), nullable=False, server_default=""),
        sa.Column("sender", sa.String(320), nullable=False, server_default=""),
        sa.Column("sender_domain", sa.String(255), nullable=False, server_default=""),
        sa.Column("spf", sa.String(16), nullable=False, server_default="none"),
        sa.Column("dkim", sa.String(16), nullable=False, server_default="none"),
        sa.Column("dmarc", sa.String(16), nullable=False, server_default="none"),
        sa.Column("url_count", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("has_dangerous_attachment", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("in_test", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("top_features", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.ForeignKeyConstraint(["scan_run_id"], ["phish_scan_runs.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_phish_messages_scan_run_id", "phish_messages", ["scan_run_id"])
    op.create_index("ix_phish_messages_msg_id", "phish_messages", ["msg_id"])
    op.create_index("ix_phish_messages_label_pred", "phish_messages", ["label_pred"])
    op.create_index("ix_phish_messages_in_test", "phish_messages", ["in_test"])

    # ---- phish_model_versions ----
    op.create_table(
        "phish_model_versions",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("scan_run_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("version_label", sa.String(64), nullable=False, server_default=""),
        sa.Column("algorithm", sa.String(32), nullable=False, server_default=""),
        sa.Column("params", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("dataset_hash", sa.String(64), nullable=False, server_default=""),
        sa.Column("accuracy", sa.Float(), nullable=False, server_default="0"),
        sa.Column("precision", sa.Float(), nullable=False, server_default="0"),
        sa.Column("recall", sa.Float(), nullable=False, server_default="0"),
        sa.Column("f1", sa.Float(), nullable=False, server_default="0"),
        sa.Column("roc_auc", sa.Float(), nullable=True),
        sa.Column("false_positive_rate", sa.Float(), nullable=False, server_default="0"),
        sa.Column("false_negative_rate", sa.Float(), nullable=False, server_default="0"),
        sa.Column("train_seconds", sa.Float(), nullable=False, server_default="0"),
        sa.Column("infer_ms_per_msg", sa.Float(), nullable=False, server_default="0"),
        sa.Column("model_path", sa.String(512), nullable=False, server_default=""),
        sa.Column("metrics", postgresql.JSONB(), nullable=False, server_default=sa.text("'{}'::jsonb")),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["scan_run_id"], ["phish_scan_runs.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_phish_model_versions_scan_run_id", "phish_model_versions", ["scan_run_id"])

    # ---- phish_findings ----
    op.create_table(
        "phish_findings",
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
        sa.ForeignKeyConstraint(["scan_run_id"], ["phish_scan_runs.id"], ondelete="CASCADE"),
    )
    for col in ("scan_run_id", "finding_type", "severity", "target", "finding_key"):
        op.create_index(f"ix_phish_findings_{col}", "phish_findings", [col])

    # ---- phish_remediation_items (cross-scan) ----
    op.create_table(
        "phish_remediation_items",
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
        sa.UniqueConstraint("finding_key", name="uq_phish_remediation_items_finding_key"),
    )
    op.create_index("ix_phish_remediation_items_finding_key", "phish_remediation_items", ["finding_key"])
    op.create_index("ix_phish_remediation_items_severity", "phish_remediation_items", ["severity"])
    op.create_index("ix_phish_remediation_items_status", "phish_remediation_items", ["status"])


def downgrade() -> None:
    op.drop_table("phish_remediation_items")
    op.drop_table("phish_findings")
    op.drop_table("phish_model_versions")
    op.drop_table("phish_messages")
    op.drop_table("phish_scan_runs")
