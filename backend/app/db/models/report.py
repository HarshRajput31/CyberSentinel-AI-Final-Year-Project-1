"""Generated-report records (Phase 10). Each generated report is timestamped, uniquely
identified, audited and (best-effort) exported to the git-ignored reports/generated/ dir."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, String, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, new_uuid


class ReportRun(Base):
    __tablename__ = "report_runs"

    id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), primary_key=True, default=new_uuid)
    report_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    params: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    document: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    severity_counts: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    release_status: Mapped[str] = mapped_column(String(16), nullable=False, default="")
    md_path: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    json_path: Mapped[str] = mapped_column(String(512), nullable=False, default="")
    created_by: Mapped[uuid.UUID | None] = mapped_column(PgUUID(as_uuid=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
