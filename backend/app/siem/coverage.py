"""MITRE ATT&CK detection-coverage reporting and security-posture assessment.

All figures are computed from real stored data (rules, alerts, incidents). The posture
score is a transparent, documented heuristic — never a fabricated number.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models.alert import Alert
from app.db.models.detection import DetectionRule
from app.db.models.event import Event
from app.db.models.incident import Incident
from app.siem._util import row_dict

# ATT&CK tactics we aim to cover in the MVP (denominator for the coverage dimension).
TARGET_TACTICS = [
    "initial_access", "execution", "persistence", "privilege_escalation",
    "defense_evasion", "credential_access", "discovery", "lateral_movement",
    "collection", "command_and_control", "exfiltration", "impact",
]


def attack_coverage(db: Session) -> dict[str, Any]:
    rules = list(db.scalars(select(DetectionRule).where(DetectionRule.enabled.is_(True))).all())
    by_technique: dict[str, dict[str, Any]] = {}
    tactics_covered: set[str] = set()
    for r in rules:
        if r.attack_tactic:
            tactics_covered.add(r.attack_tactic)
        tech = r.attack_technique or "unmapped"
        entry = by_technique.setdefault(
            tech, {"technique": tech, "tactic": r.attack_tactic, "rule_count": 0, "alert_count": 0}
        )
        entry["rule_count"] += 1

    alert_by_tech = row_dict(
        db.execute(
            select(Alert.attack_technique, func.count()).group_by(Alert.attack_technique)
        ).all()
    )
    for tech, entry in by_technique.items():
        entry["alert_count"] = alert_by_tech.get(tech, 0)

    return {
        "techniques": sorted(by_technique.values(), key=lambda e: e["technique"]),
        "techniques_with_rules": len([t for t in by_technique if t != "unmapped"]),
        "tactics_covered": sorted(tactics_covered),
        "tactics_target": TARGET_TACTICS,
        "tactic_coverage_pct": round(100 * len(tactics_covered) / len(TARGET_TACTICS), 1),
        "enabled_rule_count": len(rules),
    }


def security_posture(db: Session) -> dict[str, Any]:
    cov = attack_coverage(db)
    open_incidents = db.scalar(
        select(func.count()).select_from(Incident).where(Incident.status != "closed")
    ) or 0
    crit_high_incidents = db.scalar(
        select(func.count()).select_from(Incident).where(
            Incident.status != "closed", Incident.severity.in_(("high", "critical"))
        )
    ) or 0
    open_alerts = db.scalar(
        select(func.count()).select_from(Alert).where(Alert.status == "new")
    ) or 0
    total_events = db.scalar(select(func.count()).select_from(Event)) or 0

    # Transparent heuristic: start at 100, subtract pressure from open work.
    coverage_component = cov["tactic_coverage_pct"]  # 0..100
    pressure = min(50, crit_high_incidents * 15 + open_incidents * 3 + open_alerts * 0.5)
    score = max(0, round(0.6 * coverage_component + 0.4 * 100 - pressure, 1))
    grade = (
        "A" if score >= 85 else "B" if score >= 70 else "C" if score >= 55 else "D" if score >= 40 else "F"
    )

    return {
        "score": score,
        "grade": grade,
        "method": "0.6*tactic_coverage + 0.4*100 - open-work pressure (documented heuristic)",
        "coverage": cov,
        "open_incidents": open_incidents,
        "critical_high_incidents": crit_high_incidents,
        "open_alerts": open_alerts,
        "total_events": total_events,
    }


def siem_stats(db: Session) -> dict[str, Any]:
    """Headline counts for the SOC dashboard (all real)."""
    sev_counts = row_dict(
        db.execute(
            select(Alert.severity, func.count()).where(Alert.status != "false_positive")
            .group_by(Alert.severity)
        ).all()
    )
    return {
        "events": db.scalar(select(func.count()).select_from(Event)) or 0,
        "alerts": db.scalar(
            select(func.count()).select_from(Alert).where(Alert.status != "false_positive")
        ) or 0,
        "alerts_by_severity": sev_counts,
        "new_alerts": db.scalar(select(func.count()).select_from(Alert).where(Alert.status == "new")) or 0,
        "open_incidents": db.scalar(
            select(func.count()).select_from(Incident).where(Incident.status != "closed")
        ) or 0,
        "enabled_rules": db.scalar(
            select(func.count()).select_from(DetectionRule).where(DetectionRule.enabled.is_(True))
        ) or 0,
    }
