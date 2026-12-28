"""Detection rule (Sigma-subset) model (FR-012). Rules are synced from YAML on disk."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, new_uuid


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), primary_key=True, default=new_uuid)
    rule_id: Mapped[str] = mapped_column(String(128), nullable=False, unique=True, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    # 'sigma-subset' — we do NOT claim full Sigma compatibility (see docs/KNOWN_ISSUES).
    source: Mapped[str] = mapped_column(String(32), nullable=False, default="sigma-subset")
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="medium")
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    attack_tactic: Mapped[str | None] = mapped_column(String(64), nullable=True)
    attack_technique: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    # logsource selects which events the rule applies to (category / source_type).
    logsource: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    # detection holds the Sigma-subset condition tree (see siem/detection/sigma.py).
    detection: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    false_positives: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )
