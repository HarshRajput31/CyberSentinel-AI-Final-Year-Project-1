"""Live-ingest + monitoring-mode service."""

from __future__ import annotations

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.logging import get_logger
from app.db.models.event import Event
from app.db.models.platform import PlatformConfig
from app.siem.correlation import correlate
from app.siem.detection.engine import run_detection
from app.siem.ingest import ingest_records
from app.siem.schema import SourceType

logger = get_logger("app.live")

MODES = ("live", "demo", "hybrid")
LIVE_SOURCE_TYPES = ("linux_auth", "host_metrics", "host_net", "host_process", "nginx")
MAX_RECORDS_PER_REQUEST = 2000       # resource limit / backpressure


# ----------------------------- monitoring mode -----------------------------
def get_mode(db: Session) -> str:
    row = db.get(PlatformConfig, "monitoring_mode")
    mode = (row.value or {}).get("mode") if row else None
    return mode if mode in MODES else "demo"


def set_mode(db: Session, mode: str) -> str:
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    row = db.get(PlatformConfig, "monitoring_mode")
    if row is None:
        row = PlatformConfig(key="monitoring_mode", value={"mode": mode})
        db.add(row)
    else:
        row.value = {"mode": mode}
    db.flush()
    return mode


def classification_filter(mode: str) -> str | None:
    """Return the data_classification a query should filter to for a mode (None = all)."""
    if mode == "live":
        return "live"
    if mode == "demo":
        return "synthetic"
    return None  # hybrid -> both


# ----------------------------- live ingestion -----------------------------
def ingest_live(db: Session, *, source_type: str, records: list[Any], collector: str) -> dict[str, Any]:
    try:
        st = SourceType(source_type)
    except ValueError as exc:
        raise ValueError(f"unknown source_type '{source_type}'") from exc
    if len(records) > MAX_RECORDS_PER_REQUEST:
        records = records[:MAX_RECORDS_PER_REQUEST]
    res = ingest_records(db, st, records, classification="live", collector=collector or "collector")
    detection = run_detection(db, event_ids=res.new_event_ids)
    corr = correlate(db)
    logger.info("live_ingest", extra={"source": source_type, "collector": collector,
                                      "inserted": res.inserted, "alerts": detection.alerts_created})
    return {
        "source_type": source_type, "collector": collector or "collector",
        "parsed": res.parsed, "inserted": res.inserted, "duplicates": res.duplicates,
        "errors": res.errors, "alerts_created": detection.alerts_created,
        "incidents": corr,
    }


# ----------------------------- source status / freshness -----------------------------
def live_source_status(db: Session) -> dict[str, Any]:
    """Per live source: event count + last_seen + collector (NOT CONNECTED if none seen)."""
    sources = []
    for st in LIVE_SOURCE_TYPES:
        count = db.scalar(
            select(func.count()).select_from(Event)
            .where(Event.source_type == st, Event.data_classification == "live")
        ) or 0
        last_seen = db.scalar(
            select(func.max(Event.ingested_at))
            .where(Event.source_type == st, Event.data_classification == "live")
        )
        collector = db.scalar(
            select(Event.collector).where(Event.source_type == st, Event.data_classification == "live")
            .order_by(Event.ingested_at.desc()).limit(1)
        )
        sources.append({
            "source_type": st,
            "status": "connected" if count > 0 else "not_connected",
            "event_count": count,
            "last_seen": last_seen.isoformat() if last_seen else None,
            "collector": collector or None,
        })
    live_total = db.scalar(
        select(func.count()).select_from(Event).where(Event.data_classification == "live")
    ) or 0
    synthetic_total = db.scalar(
        select(func.count()).select_from(Event).where(Event.data_classification == "synthetic")
    ) or 0
    return {"mode": get_mode(db), "live_events": live_total, "synthetic_events": synthetic_total,
            "sources": sources}
