"""Event search & explorer routes (FR-011)."""

from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import require_role
from app.core.errors import NotFoundError
from app.db.models.event import Event
from app.db.models.user import Role
from app.db.session import get_db
from app.schemas.siem import EventOut, EventSearchOut
from app.siem.search import EventFilters, facets, search_events

router = APIRouter(prefix="/events", tags=["events"])


@router.get("", response_model=EventSearchOut, dependencies=[Depends(require_role(Role.viewer))])
def search(
    db: Session = Depends(get_db),
    q: str | None = Query(None, description="Full-text query"),
    source_type: str | None = None,
    category: str | None = None,
    host: str | None = None,
    user: str | None = None,
    source_ip: str | None = None,
    outcome: str | None = None,
    from_time: datetime | None = None,
    to_time: datetime | None = None,
    classification: str | None = Query(None, pattern="^(live|synthetic)$", description="explicit provenance filter"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> EventSearchOut:
    from app.live.service import classification_filter, get_mode
    # Default provenance filter follows the monitoring mode (live/demo/hybrid) unless the
    # caller passes an explicit `classification`.
    effective = classification if classification is not None else classification_filter(get_mode(db))
    filters = EventFilters(
        q=q, source_type=source_type, category=category, host=host, user=user,
        source_ip=source_ip, outcome=outcome, from_time=from_time, to_time=to_time,
        data_classification=effective,
    )
    items, total = search_events(db, filters, limit=limit, offset=offset)
    return EventSearchOut(
        items=[EventOut.model_validate(e) for e in items], total=total, limit=limit, offset=offset
    )


@router.get("/facets", dependencies=[Depends(require_role(Role.viewer))])
def event_facets(db: Session = Depends(get_db)) -> dict:
    return facets(db)


@router.get("/{event_id}", response_model=EventOut, dependencies=[Depends(require_role(Role.viewer))])
def get_event(event_id: uuid.UUID, db: Session = Depends(get_db)) -> EventOut:
    ev = db.get(Event, event_id)
    if ev is None:
        raise NotFoundError("Event not found")
    return EventOut.model_validate(ev)
