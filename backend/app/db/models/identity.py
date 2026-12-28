"""Active Directory security lab models (L1 / SVC-IDENTITY, Phase 05).

Persist the results of a synthetic identity-security scan: the run, the AD user/group
inventory snapshot, findings and cross-scan remediation tracking.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, new_uuid


class IdentityScanRun(Base):
    __tablename__ = "identity_scan_runs"

    id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), primary_key=True, default=new_uuid)
    label: Mapped[str] = mapped_column(String(64), nullable=False, default="scan")
    domain_name: Mapped[str] = mapped_column(String(128), nullable=False, default="CORP.LOCAL")
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    user_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    group_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    finding_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    findings_by_severity: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    posture_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    posture_grade: Mapped[str] = mapped_column(String(2), nullable=False, default="F")
    metrics: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)


class AdUserRow(Base):
    __tablename__ = "ad_users"

    id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), primary_key=True, default=new_uuid)
    scan_run_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("identity_scan_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    sam: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    display_name: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    groups: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    admin_count: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    privileged: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    pwd_last_set: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    pwd_never_expires: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    last_logon: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    is_service_account: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    spn: Mapped[str | None] = mapped_column(String(255), nullable=True)
    risk_score: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    risk_band: Mapped[str] = mapped_column(String(16), nullable=False, default="low")


class AdGroupRow(Base):
    __tablename__ = "ad_groups"

    id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), primary_key=True, default=new_uuid)
    scan_run_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("identity_scan_runs.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    privileged: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    members: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    member_groups: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    member_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class IdentityFinding(Base):
    __tablename__ = "identity_findings"

    id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), primary_key=True, default=new_uuid)
    scan_run_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("identity_scan_runs.id", ondelete="CASCADE"), nullable=False, index=True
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
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class IdentityRemediationItem(Base):
    """Cross-scan remediation tracking, keyed by a stable finding key."""

    __tablename__ = "identity_remediation_items"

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
    opened_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )
