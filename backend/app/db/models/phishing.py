"""Phishing-detection lab models (L4 / SVC-PHISH, Phase 06).

Persist the results of a phishing-detection scan: the run, the classified-message
snapshot, trained model versions (with measured metrics), findings and cross-scan
remediation tracking.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, new_uuid


class PhishScanRun(Base):
    __tablename__ = "phish_scan_runs"

    id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), primary_key=True, default=new_uuid)
    label: Mapped[str] = mapped_column(String(64), nullable=False, default="scan")
    dataset_name: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    message_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    train_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    test_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    finding_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    findings_by_severity: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    best_model: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    posture_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    posture_grade: Mapped[str] = mapped_column(String(2), nullable=False, default="F")
    metrics: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)


class PhishMessageRow(Base):
    __tablename__ = "phish_messages"

    id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), primary_key=True, default=new_uuid)
    scan_run_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("phish_scan_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    msg_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    label_true: Mapped[str] = mapped_column(String(16), nullable=False)
    label_pred: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    subject: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    sender: Mapped[str] = mapped_column(String(320), nullable=False, default="")
    sender_domain: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    spf: Mapped[str] = mapped_column(String(16), nullable=False, default="none")
    dkim: Mapped[str] = mapped_column(String(16), nullable=False, default="none")
    dmarc: Mapped[str] = mapped_column(String(16), nullable=False, default="none")
    url_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    has_dangerous_attachment: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    in_test: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    top_features: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)


class PhishModelVersion(Base):
    __tablename__ = "phish_model_versions"

    id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), primary_key=True, default=new_uuid)
    scan_run_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("phish_scan_runs.id", ondelete="CASCADE"), nullable=True, index=True
    )
    version_label: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    algorithm: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    params: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    dataset_hash: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    accuracy: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    precision: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    recall: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    f1: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    roc_auc: Mapped[float | None] = mapped_column(Float, nullable=True)
    false_positive_rate: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    false_negative_rate: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    train_seconds: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    infer_ms_per_msg: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    model_path: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    metrics: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class PhishFinding(Base):
    __tablename__ = "phish_findings"

    id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), primary_key=True, default=new_uuid)
    scan_run_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("phish_scan_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    finding_type: Mapped[str] = mapped_column(String(40), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    target: Mapped[str] = mapped_column(String(512), nullable=False, default="", index=True)
    recommendation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    attack_tactic: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    attack_technique: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    evidence: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    finding_key: Mapped[str] = mapped_column(String(600), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)


class PhishRemediationItem(Base):
    """Cross-scan remediation tracking, keyed by a stable finding key."""

    __tablename__ = "phish_remediation_items"

    id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), primary_key=True, default=new_uuid)
    finding_key: Mapped[str] = mapped_column(String(600), nullable=False, unique=True, index=True)
    finding_type: Mapped[str] = mapped_column(String(40), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    target: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="open", index=True)
    owner: Mapped[str | None] = mapped_column(String(128), nullable=True)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    first_scan_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), nullable=True)
    last_seen_scan_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), nullable=True)
    resolved_scan_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), nullable=True)
    opened_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )
