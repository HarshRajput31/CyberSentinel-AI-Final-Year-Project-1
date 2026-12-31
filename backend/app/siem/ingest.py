"""Ingestion: parse -> normalize -> dedup -> store (FR-010).

Deduplication is enforced at the database level via a UNIQUE(dedup_hash) constraint
with INSERT ... ON CONFLICT DO NOTHING, so ingestion is idempotent and safe to re-run.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.core.logging import get_logger
from app.db.models.event import Event
from app.siem.parsers import ParseError, parse_record
from app.siem.schema import NormalizedEvent, SourceType

logger = get_logger("app.siem.ingest")


class IngestResult(BaseModel):
    source_type: str
    parsed: int = 0
    inserted: int = 0
    duplicates: int = 0
    errors: int = 0
    new_event_ids: list[uuid.UUID] = []


@dataclass
class _Batch:
    rows: list[dict[str, Any]] = field(default_factory=list)
    seen_hashes: set[str] = field(default_factory=set)


def _to_row(ev: NormalizedEvent, classification: str, collector: str) -> dict[str, Any]:
    return {
        "id": uuid.uuid4(),
        "event_time": ev.normalized_time(),
        "data_classification": classification,
        "collector": collector,
        "source_type": ev.source_type.value,
        "category": ev.category.value,
        "action": ev.action,
        "outcome": ev.outcome.value,
        "host": ev.host,
        "user": ev.user,
        "source_ip": ev.source_ip,
        "dest_ip": ev.dest_ip,
        "dest_port": ev.dest_port,
        "url": ev.url,
        "domain": ev.domain,
        "process": ev.process,
        "message": ev.message,
        "labels": ev.labels,
        "raw": ev.raw,
        "dedup_hash": ev.dedup_hash(),
    }


def ingest_records(
    db: Session, source_type: SourceType, raws: list[Any], *, chunk_size: int = 1000,
    classification: str = "synthetic", collector: str = "",
) -> IngestResult:
    """Parse and store raw records for one source. Returns ingestion statistics.

    ``classification`` tags each stored event as ``synthetic`` (default) or ``live``
    (genuine telemetry from a read-only collector) for data provenance.
    """
    result = IngestResult(source_type=source_type.value)
    batch = _Batch()

    def flush() -> None:
        if not batch.rows:
            return
        stmt = (
            pg_insert(Event)
            .values(batch.rows)
            .on_conflict_do_nothing(index_elements=["dedup_hash"])
            .returning(Event.id)
        )
        inserted_ids = list(db.execute(stmt).scalars().all())
        result.inserted += len(inserted_ids)
        result.duplicates += len(batch.rows) - len(inserted_ids)
        result.new_event_ids.extend(inserted_ids)
        batch.rows.clear()
        batch.seen_hashes.clear()

    for raw in raws:
        try:
            ev = parse_record(source_type, raw)
        except ParseError:
            result.errors += 1
            continue
        result.parsed += 1
        row = _to_row(ev, classification, collector)
        h = row["dedup_hash"]
        if h in batch.seen_hashes:  # intra-batch duplicate
            result.duplicates += 1
            continue
        batch.seen_hashes.add(h)
        batch.rows.append(row)
        if len(batch.rows) >= chunk_size:
            flush()

    flush()
    return result
