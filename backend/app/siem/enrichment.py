"""IP / URL / domain analysis over STORED events only (no external scanning).

This is passive analysis of data already ingested into the SIEM — it never contacts
the indicator or any external system (SECURITY_POLICY, Phase-03 directive).
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.db.models.alert import Alert
from app.db.models.event import Event
from app.siem._util import row_dict


def analyze_ioc(db: Session, ioc_type: str, value: str) -> dict[str, Any]:
    if ioc_type == "ip":
        cond = or_(Event.source_ip == value, Event.dest_ip == value)
        alert_cond = Alert.source_ip == value
    elif ioc_type == "url":
        cond = Event.url == value
        alert_cond = None
    elif ioc_type == "domain":
        cond = Event.domain == value
        alert_cond = None
    else:
        raise ValueError("ioc_type must be ip, url or domain")

    total = db.scalar(select(func.count()).select_from(Event).where(cond)) or 0
    if total == 0:
        return {"ioc_type": ioc_type, "value": value, "event_count": 0, "seen": False}

    first_seen = db.scalar(select(func.min(Event.event_time)).where(cond))
    last_seen = db.scalar(select(func.max(Event.event_time)).where(cond))
    failures = db.scalar(
        select(func.count()).select_from(Event).where(cond, Event.outcome == "failure")
    ) or 0
    distinct_hosts = db.scalar(select(func.count(func.distinct(Event.host))).where(cond)) or 0
    distinct_users = db.scalar(select(func.count(func.distinct(Event.user))).where(cond)) or 0
    by_source = row_dict(
        db.execute(select(Event.source_type, func.count()).where(cond).group_by(Event.source_type)).all()
    )
    by_action = row_dict(
        db.execute(
            select(Event.action, func.count()).where(cond).group_by(Event.action)
            .order_by(func.count().desc()).limit(10)
        ).all()
    )
    related_alerts = (
        db.scalar(select(func.count()).select_from(Alert).where(alert_cond)) or 0
        if alert_cond is not None
        else 0
    )

    # Simple, transparent risk heuristic from the observed data (not a reputation lookup).
    failure_ratio = failures / total if total else 0
    risk = "high" if related_alerts or failure_ratio > 0.5 else "medium" if failure_ratio > 0.2 else "low"

    return {
        "ioc_type": ioc_type,
        "value": value,
        "seen": True,
        "event_count": total,
        "failure_count": failures,
        "failure_ratio": round(failure_ratio, 3),
        "first_seen": first_seen,
        "last_seen": last_seen,
        "distinct_hosts": distinct_hosts,
        "distinct_users": distinct_users,
        "by_source": by_source,
        "top_actions": by_action,
        "related_alerts": related_alerts,
        "risk": risk,
        "note": "Risk is a transparent heuristic over stored events; no external lookup performed.",
    }
