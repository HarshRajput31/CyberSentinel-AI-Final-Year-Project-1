"""Detection engine: evaluate enabled rules over events and raise alerts (FR-012).

Each rule is pre-filtered by its logsource (category / source_type) so only relevant
events are evaluated — keeping 10k events x dozens of rules tractable in PostgreSQL.
Alerts are idempotent via a unique dedup_key = sha1(rule_id + event_id).
"""

from __future__ import annotations

import hashlib
import uuid
from typing import Any

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.db.models.alert import Alert, FalsePositiveRule
from app.db.models.detection import DetectionRule
from app.db.models.event import Event
from app.siem.detection import sigma


class DetectionResult(BaseModel):
    rules_evaluated: int = 0
    events_scanned: int = 0
    alerts_created: int = 0


def event_fields(ev: Event) -> dict[str, Any]:
    """Flat field dict the matcher evaluates against."""
    return {
        "source_type": ev.source_type,
        "category": ev.category,
        "action": ev.action,
        "outcome": ev.outcome,
        "host": ev.host,
        "user": ev.user,
        "source_ip": ev.source_ip,
        "dest_ip": ev.dest_ip,
        "dest_port": ev.dest_port,
        "url": ev.url,
        "domain": ev.domain,
        "process": ev.process,
        "message": ev.message,
        "labels": ev.labels or {},
        "raw": ev.raw or {},
    }


def _dedup_key(rule_id: str, event_id: uuid.UUID) -> str:
    return hashlib.sha1(f"{rule_id}:{event_id}".encode()).hexdigest()


def _fp_match(fp: FalsePositiveRule, ev: Event, rule_slug: str) -> bool:
    if fp.rule_slug and fp.rule_slug != rule_slug:
        return False
    for field in ("host", "user", "source_ip"):
        want = getattr(fp, field)
        if want is not None and want != getattr(ev, field):
            return False
    # at least one constraint must be set to avoid suppressing everything
    return any(getattr(fp, f) for f in ("host", "user", "source_ip", "rule_slug"))


def run_detection(
    db: Session, event_ids: list[uuid.UUID] | None = None, *, chunk_size: int = 1000
) -> DetectionResult:
    result = DetectionResult()
    rules = list(db.scalars(select(DetectionRule).where(DetectionRule.enabled.is_(True))).all())
    fp_rules = list(db.scalars(select(FalsePositiveRule)).all())
    result.rules_evaluated = len(rules)

    rows: list[dict[str, Any]] = []

    def flush() -> None:
        if not rows:
            return
        stmt = (
            pg_insert(Alert)
            .values(rows)
            .on_conflict_do_nothing(index_elements=["dedup_key"])
            .returning(Alert.id)
        )
        result.alerts_created += len(list(db.execute(stmt).scalars().all()))
        rows.clear()

    for rule in rules:
        q = select(Event)
        ls = rule.logsource or {}
        if ls.get("source_type"):
            q = q.where(Event.source_type == ls["source_type"])
        if ls.get("category"):
            q = q.where(Event.category == ls["category"])
        if event_ids is not None:
            if not event_ids:
                continue
            q = q.where(Event.id.in_(event_ids))

        for ev in db.scalars(q).all():
            result.events_scanned += 1
            if not sigma.evaluate(rule.detection, event_fields(ev)):
                continue
            suppressed = any(_fp_match(fp, ev, rule.rule_id) for fp in fp_rules)
            rows.append(
                {
                    "id": uuid.uuid4(),
                    "rule_id": rule.id,
                    "rule_slug": rule.rule_id,
                    "event_id": ev.id,
                    "title": rule.title,
                    "severity": rule.severity,
                    "status": "false_positive" if suppressed else "new",
                    "attack_tactic": rule.attack_tactic,
                    "attack_technique": rule.attack_technique,
                    "event_time": ev.event_time,
                    "host": ev.host,
                    "user": ev.user,
                    "source_ip": ev.source_ip,
                    "matched": {"rule": rule.rule_id, "action": ev.action, "message": ev.message[:200]},
                    "dedup_key": _dedup_key(rule.rule_id, ev.id),
                    "incident_id": None,
                }
            )
            if len(rows) >= chunk_size:
                flush()

    flush()
    return result
