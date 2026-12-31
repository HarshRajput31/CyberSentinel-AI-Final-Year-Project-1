"""Indexed event search with filtering and pagination (FR-011).

Full-text uses the generated `search_vector` tsvector (GIN-indexed) via plainto_tsquery.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import Select, func, select, text
from sqlalchemy.orm import Session

from app.db.models.event import Event
from app.siem._util import row_dict


class EventFilters:
    def __init__(
        self,
        q: str | None = None,
        source_type: str | None = None,
        category: str | None = None,
        host: str | None = None,
        user: str | None = None,
        source_ip: str | None = None,
        outcome: str | None = None,
        from_time: datetime | None = None,
        to_time: datetime | None = None,
        data_classification: str | None = None,
    ):
        self.q = q
        self.source_type = source_type
        self.category = category
        self.host = host
        self.user = user
        self.source_ip = source_ip
        self.outcome = outcome
        self.from_time = from_time
        self.to_time = to_time
        self.data_classification = data_classification


def _apply(stmt: Select, f: EventFilters) -> Select:
    if f.q:
        stmt = stmt.where(text("search_vector @@ plainto_tsquery('simple', :q)")).params(q=f.q)
    if f.source_type:
        stmt = stmt.where(Event.source_type == f.source_type)
    if f.category:
        stmt = stmt.where(Event.category == f.category)
    if f.host:
        stmt = stmt.where(Event.host == f.host)
    if f.user:
        stmt = stmt.where(Event.user == f.user)
    if f.source_ip:
        stmt = stmt.where(Event.source_ip == f.source_ip)
    if f.outcome:
        stmt = stmt.where(Event.outcome == f.outcome)
    if f.data_classification:
        stmt = stmt.where(Event.data_classification == f.data_classification)
    if f.from_time:
        stmt = stmt.where(Event.event_time >= f.from_time)
    if f.to_time:
        stmt = stmt.where(Event.event_time <= f.to_time)
    return stmt


def search_events(
    db: Session, filters: EventFilters, *, limit: int = 50, offset: int = 0
) -> tuple[list[Event], int]:
    base = _apply(select(Event), filters)
    total = db.scalar(_apply(select(func.count()).select_from(Event), filters)) or 0
    items = list(
        db.scalars(base.order_by(Event.event_time.desc()).limit(limit).offset(offset)).all()
    )
    return items, total


def facets(db: Session) -> dict[str, Any]:
    """Aggregate counts for the explorer sidebar (by source and category)."""
    by_source = row_dict(
        db.execute(select(Event.source_type, func.count()).group_by(Event.source_type)).all()
    )
    by_category = row_dict(
        db.execute(select(Event.category, func.count()).group_by(Event.category)).all()
    )
    total = db.scalar(select(func.count()).select_from(Event)) or 0
    return {"total": total, "by_source": by_source, "by_category": by_category}
