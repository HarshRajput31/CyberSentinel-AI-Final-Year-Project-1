"""Audit logging service (FR-007)."""

from __future__ import annotations

import uuid

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models.audit import AuditLog


def record(
    db: Session,
    *,
    action: str,
    outcome: str = "success",
    actor_id: uuid.UUID | None = None,
    actor_label: str = "system",
    target: str | None = None,
    source_ip: str | None = None,
    detail: dict | None = None,
) -> AuditLog:
    entry = AuditLog(
        action=action,
        outcome=outcome,
        actor_id=actor_id,
        actor_label=actor_label,
        target=target,
        source_ip=source_ip,
        detail=detail or {},
    )
    db.add(entry)
    db.flush()
    return entry


def list_recent(db: Session, limit: int = 100, offset: int = 0) -> tuple[list[AuditLog], int]:
    stmt = select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit).offset(offset)
    items = list(db.scalars(stmt).all())
    total = db.scalar(select(func.count()).select_from(AuditLog)) or 0
    return items, total
