"""Deterministic scenario replay + reset for the digital twin.

Replay injects a scenario's prerecorded events through the normal SIEM pipeline
(ingest → detect → correlate) and records exactly which events, alerts and incidents
it produced, so a subsequent ``reset`` can remove precisely that data. ``mode="full"``
additionally triggers the relevant live lab scans (L4/L5) for an end-to-end run.

Nothing here performs a live attack: scenarios are replays of synthetic, prerecorded
telemetry that is clearly tagged ``synthetic: true``.
"""

from __future__ import annotations

import uuid
from collections import Counter
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.core.logging import get_logger
from app.db.models.alert import Alert
from app.db.models.event import Event
from app.db.models.incident import Incident
from app.db.models.twin import TwinScenarioRun
from app.siem.correlation import correlate
from app.siem.detection.engine import run_detection
from app.siem.ingest import ingest_records
from app.siem.schema import SourceType
from app.twin.schema import Scenario

logger = get_logger("app.twin.replay")

_TEXT_SOURCES = {SourceType.nginx, SourceType.linux_auth}


def _raws_by_source(scenario: Scenario) -> dict[SourceType, list[Any]]:
    bundle: dict[SourceType, list[Any]] = {}
    for ev in scenario.events:
        st = SourceType(ev.source_type)
        payload: Any = ev.raw.get("_line") if st in _TEXT_SOURCES else ev.raw
        bundle.setdefault(st, []).append(payload)
    return bundle


def replay(
    db: Session, scenario: Scenario, *, mode: str = "events", actor_label: str = "system"
) -> dict[str, Any]:
    """Replay a scenario. mode='events' (deterministic SIEM injection) or 'full' (+ lab scans)."""
    bundle = _raws_by_source(scenario)
    new_ids: list[uuid.UUID] = []
    source_stats: dict[str, dict[str, int]] = {}
    for source_type, raws in bundle.items():
        res = ingest_records(db, source_type, raws)
        new_ids.extend(res.new_event_ids)
        source_stats[source_type.value] = {
            "parsed": res.parsed, "inserted": res.inserted, "duplicates": res.duplicates, "errors": res.errors,
        }

    detection = run_detection(db, event_ids=new_ids)
    correlate(db)

    # Gather the alerts/incidents produced by THIS run's events (for precise reset).
    alerts = list(db.execute(select(Alert).where(Alert.event_id.in_(new_ids))).scalars().all()) if new_ids else []
    alert_ids = [a.id for a in alerts]
    incident_ids = sorted({a.incident_id for a in alerts if a.incident_id is not None}, key=str)
    primary_incident_id = None
    if incident_ids:
        counts = Counter(a.incident_id for a in alerts if a.incident_id is not None)
        primary_incident_id = counts.most_common(1)[0][0]

    lab_runs: dict[str, Any] = {}
    if mode == "full":
        lab_runs = _run_labs(db, scenario)

    run = TwinScenarioRun(
        scenario_id=scenario.scenario_id,
        scenario_name=scenario.name,
        mode=mode,
        event_count=len(new_ids),
        alert_count=len(alert_ids),
        incident_count=len(incident_ids),
        event_ids=[str(i) for i in new_ids],
        alert_ids=[str(i) for i in alert_ids],
        incident_ids=[str(i) for i in incident_ids],
        primary_incident_id=primary_incident_id,
        details={"sources": source_stats, "detection": detection.model_dump(),
                 "attack_techniques": scenario.attack_techniques, "lab_runs": lab_runs,
                 "sources_correlated": sorted(s.value for s in bundle)},
    )
    db.add(run)
    db.flush()

    summary = {
        "scenario_run_id": str(run.id),
        "scenario_id": scenario.scenario_id,
        "scenario_name": scenario.name,
        "mode": mode,
        "events_injected": len(new_ids),
        "alerts": len(alert_ids),
        "incidents": len(incident_ids),
        "primary_incident_id": str(primary_incident_id) if primary_incident_id else None,
        "sources": sorted(s.value for s in bundle),
        "attack_techniques": scenario.attack_techniques,
        "lab_runs": lab_runs,
    }
    logger.info("twin_scenario_replay", extra={"scenario": scenario.scenario_id, "mode": mode,
                                               "incidents": len(incident_ids)})
    return summary


def _run_labs(db: Session, scenario: Scenario) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if "phishing" in scenario.lab_scans:
        from app.phishing.scan import run_scan as phish_scan
        r = phish_scan(db, variant="tuned", label=f"twin:{scenario.scenario_id}", forward_siem=False)
        out["phishing"] = {"scan_run_id": r["scan_run_id"], "findings": r["findings"]}
    if "malware" in scenario.lab_scans:
        from app.malware.scan import run_scan as mal_scan
        r = mal_scan(db, variant="full", label=f"twin:{scenario.scenario_id}", forward_siem=False)
        out["malware"] = {"scan_run_id": r["scan_run_id"], "artifacts": r["artifacts"]}
    return out


def unified_incident(db: Session, run: TwinScenarioRun) -> dict[str, Any]:
    """The incident a scenario produced, with its per-source alert breakdown."""
    if run.primary_incident_id is None:
        return {"has_incident": False}
    incident = db.get(Incident, run.primary_incident_id)
    if incident is None:
        return {"has_incident": False}
    alerts = list(db.execute(
        select(Alert).where(Alert.incident_id == incident.id)
    ).scalars().all())
    by_source: Counter[str] = Counter()
    for a in alerts:
        ev = db.get(Event, a.event_id) if a.event_id else None
        by_source[ev.source_type if ev else "unknown"] += 1
    return {
        "has_incident": True,
        "incident_id": str(incident.id),
        "key": incident.key,
        "title": incident.title,
        "severity": incident.severity,
        "correlation_key": incident.correlation_key,
        "alert_count": len(alerts),
        "sources": dict(by_source),
        "attack_techniques": incident.attack_techniques,
    }


def reset(db: Session, *, scenario_run_id: uuid.UUID | None = None) -> dict[str, int]:
    """Remove scenario-injected events/alerts/incidents. All runs, or one run."""
    stmt = select(TwinScenarioRun)
    if scenario_run_id is not None:
        stmt = stmt.where(TwinScenarioRun.id == scenario_run_id)
    runs = list(db.execute(stmt).scalars().all())

    ev_ids: set[uuid.UUID] = set()
    al_ids: set[uuid.UUID] = set()
    inc_ids: set[uuid.UUID] = set()
    for r in runs:
        ev_ids.update(uuid.UUID(x) for x in (r.event_ids or []))
        al_ids.update(uuid.UUID(x) for x in (r.alert_ids or []))
        inc_ids.update(uuid.UUID(x) for x in (r.incident_ids or []))

    deleted = {"events": 0, "alerts": 0, "incidents": 0, "runs": len(runs)}
    if al_ids:
        deleted["alerts"] = db.execute(delete(Alert).where(Alert.id.in_(al_ids))).rowcount or 0
    if inc_ids:
        deleted["incidents"] = db.execute(delete(Incident).where(Incident.id.in_(inc_ids))).rowcount or 0
    if ev_ids:
        deleted["events"] = db.execute(delete(Event).where(Event.id.in_(ev_ids))).rowcount or 0
    for r in runs:
        db.delete(r)
    db.flush()
    logger.info("twin_scenario_reset", extra=deleted)
    return deleted
