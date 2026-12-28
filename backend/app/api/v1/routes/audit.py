"""Audit log read route (FR-007). Admin-only."""

from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, ConfigDict
from sqlalchemy.orm import Session

from app.api.deps import require_role
from app.db.models.user import Role
from app.db.session import get_db
from app.services import audit_service

router = APIRouter(prefix="/audit", tags=["audit"])


class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    actor_id: uuid.UUID | None
    actor_label: str
    action: str
    outcome: str
    target: str | None
    source_ip: str | None
    detail: dict
    created_at: datetime


class AuditListOut(BaseModel):
    items: list[AuditOut]
    total: int


@router.get("", response_model=AuditListOut, dependencies=[Depends(require_role(Role.admin))])
def list_audit(
    db: Session = Depends(get_db),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> AuditListOut:
    items, total = audit_service.list_recent(db, limit=limit, offset=offset)
    return AuditListOut(items=[AuditOut.model_validate(i) for i in items], total=total)
