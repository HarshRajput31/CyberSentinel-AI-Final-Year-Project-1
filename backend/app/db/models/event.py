"""Stored normalized security event (FR-010/011). PostgreSQL is the event store."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import DateTime, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, new_uuid


class Event(Base):
    __tablename__ = "events"

    id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), primary_key=True, default=new_uuid)
    event_time: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    ingested_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    # Data provenance: 'live' (genuine collector telemetry) or 'synthetic' (demo/seeded).
    data_classification: Mapped[str] = mapped_column(
        String(16), nullable=False, server_default="synthetic", index=True
    )
    collector: Mapped[str] = mapped_column(String(64), nullable=False, server_default="")
    source_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(128), nullable=False, default="unknown")
    outcome: Mapped[str] = mapped_column(String(16), nullable=False, default="unknown")
    host: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    user: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    dest_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    dest_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    url: Mapped[str | None] = mapped_column(Text, nullable=True)
    domain: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    process: Mapped[str | None] = mapped_column(String(512), nullable=True)
    message: Mapped[str] = mapped_column(Text, nullable=False, default="")
    labels: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    raw: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    # SHA-256 of identity fields; unique for idempotent ingestion / dedup.
    dedup_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    # Full-text search vector maintained in the migration (GIN indexed).
    # Not mapped as a writable column; populated by DB trigger/generated column.
