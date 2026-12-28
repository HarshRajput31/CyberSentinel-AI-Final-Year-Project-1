"""Alert triage & false-positive management routes (FR-012)."""

from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import client_ip, require_role
from app.core.errors import NotFoundError
from app.db.models.alert import Alert, FalsePositiveRule
from app.db.models.user import Role, User
from app.db.session import get_db
from app.schemas.siem import AlertListOut, AlertOut, AlertStatusUpdate, FalsePositiveCreate
from app.services import audit_service

router = APIRouter(prefix="/alerts", tags=["alerts"])

_VALID_STATUS = {"new", "triaged", "closed", "false_positive"}


@router.get("", response_model=AlertListOut, dependencies=[Depends(require_role(Role.viewer))])
def list_alerts(
    db: Session = Depends(get_db),
    status: str | None = None,
    severity: str | None = None,
    rule_slug: str | None = None,
    source_ip: str | None = None,
    include_false_positives: bool = False,
    from_time: datetime | None = None,
    to_time: datetime | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> AlertListOut:
    stmt = select(Alert)
    count_stmt = select(func.count()).select_from(Alert)
    conds = []
    if status:
        conds.append(Alert.status == status)
    elif not include_false_positives:
        conds.append(Alert.status != "false_positive")
    if severity:
        conds.append(Alert.severity == severity)
    if rule_slug:
        conds.append(Alert.rule_slug == rule_slug)
    if source_ip:
        conds.append(Alert.source_ip == source_ip)
    if from_time:
        conds.append(Alert.event_time >= from_time)
    if to_time:
        conds.append(Alert.event_time <= to_time)
    for c in conds:
        stmt = stmt.where(c)
        count_stmt = count_stmt.where(c)
    total = db.scalar(count_stmt) or 0
    items = list(db.scalars(stmt.order_by(Alert.event_time.desc()).limit(limit).offset(offset)).all())
    return AlertListOut(items=[AlertOut.model_validate(a) for a in items], total=total)


@router.get("/{alert_id}", response_model=AlertOut, dependencies=[Depends(require_role(Role.viewer))])
def get_alert(alert_id: uuid.UUID, db: Session = Depends(get_db)) -> AlertOut:
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise NotFoundError("Alert not found")
    return AlertOut.model_validate(alert)


@router.patch("/{alert_id}", response_model=AlertOut)
def update_alert(
    alert_id: uuid.UUID,
    body: AlertStatusUpdate,
    db: Session = Depends(get_db),
    analyst: User = Depends(require_role(Role.analyst)),
    ip: str = Depends(client_ip),
) -> AlertOut:
    if body.status not in _VALID_STATUS:
        raise NotFoundError(f"Invalid status '{body.status}'")
    alert = db.get(Alert, alert_id)
    if alert is None:
        raise NotFoundError("Alert not found")
    alert.status = body.status
    db.flush()
    audit_service.record(
        db, action="alert.update", actor_id=analyst.id, actor_label=analyst.username,
        target=str(alert.id), source_ip=ip, detail={"status": body.status},
    )
    return AlertOut.model_validate(alert)


@router.post("/false-positives", dependencies=[Depends(require_role(Role.analyst))])
def create_false_positive(
    body: FalsePositiveCreate,
    db: Session = Depends(get_db),
    analyst: User = Depends(require_role(Role.analyst)),
    ip: str = Depends(client_ip),
) -> dict:
    if not any([body.rule_slug, body.host, body.user, body.source_ip]):
        raise NotFoundError("A false-positive suppression needs at least one match field")
    fp = FalsePositiveRule(
        rule_slug=body.rule_slug, host=body.host, user=body.user, source_ip=body.source_ip,
        reason=body.reason, created_by=analyst.id,
    )
    db.add(fp)
    # Retroactively suppress matching open alerts.
    stmt = select(Alert).where(Alert.status.in_(("new", "triaged")))
    if body.rule_slug:
        stmt = stmt.where(Alert.rule_slug == body.rule_slug)
    if body.host:
        stmt = stmt.where(Alert.host == body.host)
    if body.user:
        stmt = stmt.where(Alert.user == body.user)
    if body.source_ip:
        stmt = stmt.where(Alert.source_ip == body.source_ip)
    suppressed = 0
    for alert in db.scalars(stmt).all():
        alert.status = "false_positive"
        suppressed += 1
    db.flush()
    audit_service.record(
        db, action="alert.false_positive_rule", actor_id=analyst.id, actor_label=analyst.username,
        source_ip=ip, detail={"suppressed": suppressed, "reason": body.reason},
    )
    return {"suppressed": suppressed, "false_positive_rule_id": str(fp.id)}
