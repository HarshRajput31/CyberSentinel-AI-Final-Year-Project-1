"""End-to-end SIEM pipeline: ingest -> detect -> correlate."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.core.logging import get_logger
from app.siem.correlation import correlate
from app.siem.detection.engine import run_detection
from app.siem.ingest import ingest_records
from app.siem.schema import SourceType

logger = get_logger("app.siem.pipeline")


def process_source(db: Session, source_type: SourceType, raws: list[Any]) -> dict[str, Any]:
    """Ingest one source's records then run detection over the new events."""
    ingest = ingest_records(db, source_type, raws)
    detection = run_detection(db, event_ids=ingest.new_event_ids)
    return {"ingest": ingest.model_dump(mode="json"), "detection": detection.model_dump()}


def process_bundle(db: Session, bundle: dict[SourceType, list[Any]]) -> dict[str, Any]:
    """Ingest multiple sources, run detection over all new events, then correlate."""
    summary: dict[str, Any] = {"sources": {}, "totals": {"parsed": 0, "inserted": 0, "duplicates": 0, "errors": 0}}
    new_ids: list[Any] = []
    for source_type, raws in bundle.items():
        res = ingest_records(db, source_type, raws)
        new_ids.extend(res.new_event_ids)
        summary["sources"][source_type.value] = res.model_dump(mode="json", exclude={"new_event_ids"})
        for k in summary["totals"]:
            summary["totals"][k] += getattr(res, k)

    detection = run_detection(db, event_ids=new_ids)
    corr = correlate(db)
    summary["detection"] = detection.model_dump()
    summary["correlation"] = corr
    logger.info("pipeline_complete", extra=summary["totals"])
    return summary
