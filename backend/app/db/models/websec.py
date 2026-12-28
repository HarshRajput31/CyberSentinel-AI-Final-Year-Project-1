"""Web-security lab models (L2 / SVC-WEBSEC, Phase 04).

Persist the results of a synthetic web-security scan: the run, the HTTP transactions
analyzed, the derived API inventory, findings, masking test results, and
cross-scan remediation tracking.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, new_uuid


class WebScanRun(Base):
    __tablename__ = "web_scan_runs"

    id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), primary_key=True, default=new_uuid)
    label: Mapped[str] = mapped_column(String(64), nullable=False, default="scan")
    profile_name: Mapped[str] = mapped_column(String(128), nullable=False, default="synthetic-app")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    transaction_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    endpoint_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    finding_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    findings_by_severity: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    posture_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    posture_grade: Mapped[str] = mapped_column(String(2), nullable=False, default="F")
    metrics: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)


class HttpTransactionRow(Base):
    __tablename__ = "http_transactions"

    id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), primary_key=True, default=new_uuid)
    scan_run_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("web_scan_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    method: Mapped[str] = mapped_column(String(8), nullable=False, default="GET")
    path: Mapped[str] = mapped_column(Text, nullable=False, default="/")
    endpoint: Mapped[str] = mapped_column(String(512), nullable=False, default="/", index=True)
    status: Mapped[int] = mapped_column(Integer, nullable=False, default=200, index=True)
    src_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    user: Mapped[str | None] = mapped_column(String(255), nullable=True)
    req_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    resp_bytes: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    waf_decision: Mapped[str | None] = mapped_column(String(16), nullable=True, index=True)
    waf_rule: Mapped[str | None] = mapped_column(String(64), nullable=True)
    attack_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    is_attack: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    req_headers: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    resp_headers: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)


class WebApiEndpoint(Base):
    __tablename__ = "web_api_endpoints"

    id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), primary_key=True, default=new_uuid)
    scan_run_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("web_scan_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    method: Mapped[str] = mapped_column(String(8), nullable=False, default="GET")
    path: Mapped[str] = mapped_column(String(512), nullable=False, default="/")
    auth_required: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    sensitive: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    hits: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    statuses: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class WebFinding(Base):
    __tablename__ = "web_findings"

    id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), primary_key=True, default=new_uuid)
    scan_run_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("web_scan_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    finding_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    target: Mapped[str] = mapped_column(String(512), nullable=False, default="", index=True)
    url: Mapped[str | None] = mapped_column(Text, nullable=True)
    recommendation: Mapped[str] = mapped_column(Text, nullable=False, default="")
    owasp: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    evidence: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    finding_key: Mapped[str] = mapped_column(String(600), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class WebMaskingResult(Base):
    __tablename__ = "web_masking_results"

    id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), primary_key=True, default=new_uuid)
    scan_run_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("web_scan_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    case_id: Mapped[str] = mapped_column(String(64), nullable=False)
    field: Mapped[str] = mapped_column(String(32), nullable=False)
    should_mask: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    leaked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    masked_present: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    passed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)


class WebRemediationItem(Base):
    """Cross-scan remediation tracking, keyed by a stable finding key."""

    __tablename__ = "web_remediation_items"

    id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), primary_key=True, default=new_uuid)
    finding_key: Mapped[str] = mapped_column(String(600), nullable=False, unique=True, index=True)
    finding_type: Mapped[str] = mapped_column(String(32), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    target: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    # open | in_progress | resolved
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="open", index=True)
    owner: Mapped[str | None] = mapped_column(String(128), nullable=True)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    first_scan_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), nullable=True)
    last_seen_scan_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), nullable=True)
    resolved_scan_id: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), nullable=True)
    opened_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )
