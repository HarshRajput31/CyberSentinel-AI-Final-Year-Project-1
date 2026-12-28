"""Detection rule management routes (FR-012)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import client_ip, require_role
from app.core.errors import NotFoundError
from app.db.models.detection import DetectionRule
from app.db.models.user import Role, User
from app.db.session import get_db
from app.schemas.siem import RuleListOut, RuleOut, RuleToggle
from app.services import audit_service
from app.siem.detection.loader import sync_rules

router = APIRouter(prefix="/rules", tags=["rules"])


@router.get("", response_model=RuleListOut, dependencies=[Depends(require_role(Role.viewer))])
def list_rules(
    db: Session = Depends(get_db),
    enabled: bool | None = None,
    limit: int = Query(200, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> RuleListOut:
    stmt = select(DetectionRule).order_by(DetectionRule.rule_id)
    count_stmt = select(func.count()).select_from(DetectionRule)
    if enabled is not None:
        stmt = stmt.where(DetectionRule.enabled.is_(enabled))
        count_stmt = count_stmt.where(DetectionRule.enabled.is_(enabled))
    total = db.scalar(count_stmt) or 0
    items = list(db.scalars(stmt.limit(limit).offset(offset)).all())
    return RuleListOut(items=[RuleOut.model_validate(r) for r in items], total=total)


@router.post("/sync", dependencies=[Depends(require_role(Role.admin))])
def sync(db: Session = Depends(get_db)) -> dict:
    count = sync_rules(db)
    return {"synced": count}


@router.get("/{rule_id}", response_model=RuleOut, dependencies=[Depends(require_role(Role.viewer))])
def get_rule(rule_id: str, db: Session = Depends(get_db)) -> RuleOut:
    rule = db.scalar(select(DetectionRule).where(DetectionRule.rule_id == rule_id))
    if rule is None:
        raise NotFoundError("Rule not found")
    return RuleOut.model_validate(rule)


@router.patch("/{rule_uuid}/toggle", response_model=RuleOut)
def toggle_rule(
    rule_uuid: uuid.UUID,
    body: RuleToggle,
    db: Session = Depends(get_db),
    admin: User = Depends(require_role(Role.admin)),
    ip: str = Depends(client_ip),
) -> RuleOut:
    rule = db.get(DetectionRule, rule_uuid)
    if rule is None:
        raise NotFoundError("Rule not found")
    rule.enabled = body.enabled
    db.flush()
    audit_service.record(
        db, action="rule.toggle", actor_id=admin.id, actor_label=admin.username,
        target=rule.rule_id, source_ip=ip, detail={"enabled": body.enabled},
    )
    return RuleOut.model_validate(rule)
