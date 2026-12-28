"""Correlate alerts into incidents (FR-013).

Grouping key is the primary entity (source_ip > user > host > rule). A group becomes an
incident when it contains a high/critical alert OR >= 3 alerts, so not every alert
escalates. Open incidents with the same key are appended to rather than duplicated.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.alert import Alert
from app.db.models.incident import Incident
from app.siem.schema import Severity

_ESCALATE_SEVERITIES = {"high", "critical"}
_GROUP_THRESHOLD = 3


def _correlation_key(alert: Alert) -> str:
    if alert.source_ip:
        return f"ip:{alert.source_ip}"
    if alert.user:
        return f"user:{alert.user}"
    if alert.host:
        return f"host:{alert.host}"
    return f"rule:{alert.rule_slug}"


def _max_sev(sevs: Iterable[str]) -> str:
    best = "info"
    for s in sevs:
        if Severity(s).rank > Severity(best).rank:
            best = s
    return best


def correlate(db: Session) -> dict[str, int]:
    """Group open, non-false-positive, unlinked alerts into incidents."""
    alerts = list(
        db.scalars(
            select(Alert).where(
                Alert.incident_id.is_(None),
                Alert.status.in_(("new", "triaged")),
            )
        ).all()
    )
    groups: dict[str, list[Alert]] = defaultdict(list)
    for a in alerts:
        groups[_correlation_key(a)].append(a)

    created = updated = linked = 0
    for key, group in groups.items():
        sevs = [a.severity for a in group]
        escalate = any(s in _ESCALATE_SEVERITIES for s in sevs) or len(group) >= _GROUP_THRESHOLD
        if not escalate:
            continue

        incident = db.scalar(
            select(Incident).where(
                Incident.correlation_key == key, Incident.status != "closed"
            )
        )
        if incident is None:
            incident = Incident(
                title=f"Suspicious activity ({key})",
                severity=_max_sev(sevs),
                status="open",
                correlation_key=key,
                attack_techniques=[],
                alert_count=0,
            )
            db.add(incident)
            db.flush()
            created += 1
        else:
            updated += 1

        techniques = set(incident.attack_techniques or [])
        times = [a.event_time for a in group if a.event_time]
        for a in group:
            a.incident_id = incident.id
            if a.attack_technique:
                techniques.add(a.attack_technique)
            linked += 1
        incident.attack_techniques = sorted(techniques)
        incident.alert_count = (incident.alert_count or 0) + len(group)
        incident.severity = _max_sev([incident.severity, *sevs])
        if times:
            lo, hi = min(times), max(times)
            incident.first_seen = min(incident.first_seen, lo) if incident.first_seen else lo
            incident.last_seen = max(incident.last_seen, hi) if incident.last_seen else hi
        incident.summary = (
            f"{incident.alert_count} alert(s) correlated on {key}; "
            f"techniques: {', '.join(incident.attack_techniques) or 'n/a'}."
        )
    db.flush()
    return {"incidents_created": created, "incidents_updated": updated, "alerts_linked": linked}
