"""Incident investigation routes: list, detail+timeline, assign/status, case notes (FR-013)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import client_ip, require_role
from app.core.errors import NotFoundError
from app.db.models.alert import Alert
from app.db.models.event import Event
from app.db.models.incident import CaseNote, Incident
from app.db.models.user import Role, User
from app.db.session import get_db
from app.schemas.siem import (
    AlertOut,
    CaseNoteCreate,
    CaseNoteOut,
    IncidentDetailOut,
    IncidentListOut,
    IncidentOut,
    IncidentUpdate,
)
from app.services import audit_service, user_service

router = APIRouter(prefix="/incidents", tags=["incidents"])

_VALID_STATUS = {"open", "investigating", "contained", "closed"}


@router.get("", response_model=IncidentListOut, dependencies=[Depends(require_role(Role.viewer))])
def list_incidents(
    db: Session = Depends(get_db),
    status: str | None = None,
    severity: str | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> IncidentListOut:
    stmt = select(Incident).order_by(Incident.opened_at.desc())
    count_stmt = select(func.count()).select_from(Incident)
    if status:
        stmt = stmt.where(Incident.status == status)
        count_stmt = count_stmt.where(Incident.status == status)
    if severity:
        stmt = stmt.where(Incident.severity == severity)
        count_stmt = count_stmt.where(Incident.severity == severity)
    total = db.scalar(count_stmt) or 0
    items = list(db.scalars(stmt.limit(limit).offset(offset)).all())
    return IncidentListOut(items=[IncidentOut.model_validate(i) for i in items], total=total)


@router.get("/{incident_id}", response_model=IncidentDetailOut, dependencies=[Depends(require_role(Role.viewer))])
def get_incident(incident_id: uuid.UUID, db: Session = Depends(get_db)) -> IncidentDetailOut:
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise NotFoundError("Incident not found")
    alerts = list(
        db.scalars(select(Alert).where(Alert.incident_id == incident_id).order_by(Alert.event_time)).all()
    )
    notes = list(
        db.scalars(select(CaseNote).where(CaseNote.incident_id == incident_id).order_by(CaseNote.created_at)).all()
    )
    # Build an evidence-linked timeline from the alerts' triggering events.
    event_ids = [a.event_id for a in alerts]
    events = {
        e.id: e for e in db.scalars(select(Event).where(Event.id.in_(event_ids))).all()
    } if event_ids else {}
    timeline = []
    for a in alerts:
        ev = events.get(a.event_id)
        timeline.append(
            {
                "time": a.event_time.isoformat(),
                "alert_id": str(a.id),
                "rule": a.rule_slug,
                "severity": a.severity,
                "technique": a.attack_technique,
                "event_id": str(a.event_id),
                "message": ev.message if ev else a.matched.get("message", ""),
                "source_type": ev.source_type if ev else None,
            }
        )
    timeline.sort(key=lambda t: str(t["time"]))
    return IncidentDetailOut(
        incident=IncidentOut.model_validate(incident),
        alerts=[AlertOut.model_validate(a) for a in alerts],
        notes=[CaseNoteOut.model_validate(n) for n in notes],
        timeline=timeline,
    )


@router.patch("/{incident_id}", response_model=IncidentOut)
def update_incident(
    incident_id: uuid.UUID,
    body: IncidentUpdate,
    db: Session = Depends(get_db),
    analyst: User = Depends(require_role(Role.analyst)),
    ip: str = Depends(client_ip),
) -> IncidentOut:
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise NotFoundError("Incident not found")
    if body.status is not None:
        if body.status not in _VALID_STATUS:
            raise NotFoundError(f"Invalid status '{body.status}'")
        incident.status = body.status
        if body.status == "closed":
            incident.closed_at = datetime.now(UTC)
    if body.severity is not None:
        incident.severity = body.severity
    if body.assignee_id is not None:
        user_service.require(db, body.assignee_id)  # 404 if unknown
        incident.assignee_id = body.assignee_id
    db.flush()
    audit_service.record(
        db, action="incident.update", actor_id=analyst.id, actor_label=analyst.username,
        target=incident.key, source_ip=ip, detail=body.model_dump(exclude_none=True),
    )
    return IncidentOut.model_validate(incident)


@router.post("/{incident_id}/notes", response_model=CaseNoteOut, status_code=201)
def add_note(
    incident_id: uuid.UUID,
    body: CaseNoteCreate,
    db: Session = Depends(get_db),
    analyst: User = Depends(require_role(Role.analyst)),
    ip: str = Depends(client_ip),
) -> CaseNoteOut:
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise NotFoundError("Incident not found")
    note = CaseNote(
        incident_id=incident_id, author_id=analyst.id, author_label=analyst.username, body=body.body
    )
    db.add(note)
    db.flush()
    audit_service.record(
        db, action="incident.note_added", actor_id=analyst.id, actor_label=analyst.username,
        target=incident.key, source_ip=ip,
    )
    return CaseNoteOut.model_validate(note)
