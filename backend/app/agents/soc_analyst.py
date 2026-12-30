"""A4 — SOC Intelligence Analyst (FR-025).

Triages a SIEM alert with a deterministic core (enrich over stored events, de-duplicate,
suggest severity + verdict + next action) and an SVC-LLM reasoning layer for the
human-readable rationale (FR-022). Findings are persisted and auditable (FR-028); the
alert is advanced to ``triaged`` and a case note is attached to its incident.

No external systems are contacted by the deterministic core (enrichment is over stored
events only); LLM access is solely through the SVC-LLM gateway (FR-029).
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.agents.schema import AgentFinding
from app.core.logging import get_logger
from app.db.models.agent import AgentFindingRow
from app.db.models.alert import Alert
from app.db.models.incident import CaseNote
from app.llm import gateway
from app.siem import enrichment

logger = get_logger("app.agents.soc_analyst")

AGENT_ID = "A4"
_SEV_ORDER = ["info", "low", "medium", "high", "critical"]


def _primary_entity(alert: Alert) -> tuple[str, str]:
    """Mirror the SIEM correlation key priority: ip > user > host > rule."""
    if alert.source_ip:
        return "source_ip", alert.source_ip
    if alert.user:
        return "user", alert.user
    if alert.host:
        return "host", alert.host
    return "rule", alert.rule_slug


def _escalate(sev: str, steps: int) -> str:
    i = _SEV_ORDER.index(sev) if sev in _SEV_ORDER else 0
    return _SEV_ORDER[min(len(_SEV_ORDER) - 1, max(0, i + steps))]


def _related_alert_count(db: Session, kind: str, value: str, exclude_id: uuid.UUID) -> int:
    col = {"source_ip": Alert.source_ip, "user": Alert.user, "host": Alert.host, "rule": Alert.rule_slug}[kind]
    return db.scalar(
        select(func.count()).select_from(Alert).where(
            col == value, Alert.id != exclude_id, Alert.status != "false_positive"
        )
    ) or 0


def triage_alert(db: Session, alert: Alert, *, actor_label: str = "A4") -> AgentFinding:
    kind, entity = _primary_entity(alert)

    # --- enrich (stored events only, no external calls) ---
    ioc: dict[str, Any] = {}
    if alert.source_ip:
        ioc = enrichment.analyze_ioc(db, "ip", alert.source_ip)
    ioc_risk = ioc.get("risk")
    related = _related_alert_count(db, kind, entity, alert.id)

    # --- de-duplicate against prior findings for the same rule+entity ---
    dedup_sig = f"{alert.rule_slug}:{kind}:{entity}"
    prior = db.execute(
        select(AgentFindingRow).where(AgentFindingRow.agent_id == AGENT_ID)
        .where(AgentFindingRow.features["dedup_signature"].astext == dedup_sig)
        .order_by(AgentFindingRow.created_at.desc()).limit(1)
    ).scalars().first()
    duplicate_of = str(prior.id) if prior else None

    # --- deterministic severity / verdict / confidence ---
    base_sev = alert.severity if alert.severity in _SEV_ORDER else "low"
    steps = 0
    if ioc_risk == "high":
        steps += 1
    if related >= 3:
        steps += 1
    suggested_severity = _escalate(base_sev, min(steps, 1)) if alert.incident_id is None else _escalate(base_sev, 1)

    if alert.status == "false_positive":
        verdict = "benign"
    elif suggested_severity in ("critical", "high"):
        verdict = "malicious"
    elif suggested_severity == "medium":
        verdict = "suspicious"
    else:
        verdict = "suspicious"  # a fired detection rule is at least suspicious

    confidence = 0.5
    confidence += 0.2 if ioc_risk == "high" else (0.1 if ioc_risk == "medium" else 0.0)
    confidence += 0.15 if related >= 3 else (0.05 if related >= 1 else 0.0)
    confidence += 0.1 if alert.incident_id else 0.0
    confidence += 0.08 if alert.attack_technique else 0.0
    if duplicate_of:
        confidence = max(0.3, confidence - 0.1)
    confidence = round(min(0.98, max(0.3, confidence)), 2)

    recommended_action = _recommend(verdict, alert, kind, entity, duplicate_of)

    features: dict[str, Any] = {
        "rule": alert.rule_slug,
        "primary_entity": f"{kind}={entity}",
        "severity_in": alert.severity,
        "related_alert_count": related,
        "ioc_risk": ioc_risk,
        "ioc_event_count": ioc.get("event_count", 0),
        "attack_technique": alert.attack_technique,
        "has_incident": alert.incident_id is not None,
        "dedup_signature": dedup_sig,
        "duplicate_of": duplicate_of,
    }
    evidence: list[dict[str, Any]] = [
        {"type": "alert", "id": str(alert.id), "rule": alert.rule_slug,
         "event_time": alert.event_time.isoformat() if alert.event_time else None},
    ]
    if ioc.get("seen"):
        evidence.append({"type": "ioc", "ioc_type": "ip", "value": alert.source_ip,
                         "event_count": ioc.get("event_count"), "risk": ioc_risk})
    if alert.incident_id:
        evidence.append({"type": "incident", "id": str(alert.incident_id)})

    facts = {
        "rule": alert.rule_slug,
        "primary_entity": f"{kind}={entity}",
        "verdict": verdict,
        "suggested_severity": suggested_severity,
        "related_alert_count": related,
        "attack_technique": alert.attack_technique or "n/a",
        "ioc_risk": ioc_risk or "n/a",
        "recommended_action": recommended_action,
        "duplicate_of": duplicate_of,
    }
    result = gateway.explain(facts)

    finding = AgentFinding(
        agent_id=AGENT_ID, item_type="alert", item_ref=str(alert.id), verdict=verdict,
        confidence=confidence, suggested_severity=suggested_severity, features=features,
        rationale=result.text, recommended_action=recommended_action, evidence=evidence,
        model_meta=result.model_meta(),
    )

    row = AgentFindingRow(
        agent_id=AGENT_ID, item_type="alert", item_ref=str(alert.id), alert_id=alert.id,
        incident_id=alert.incident_id, verdict=verdict, confidence=confidence,
        suggested_severity=suggested_severity, features=features, rationale=result.text,
        recommended_action=recommended_action, evidence=evidence, model_meta=result.model_meta(),
    )
    db.add(row)
    if alert.status in ("new", "triaged"):
        alert.status = "triaged"
    if alert.incident_id:
        db.add(CaseNote(
            incident_id=alert.incident_id, author_label=actor_label,
            body=(f"A4 triage of {alert.rule_slug} ({kind}={entity}): {verdict}, "
                  f"{suggested_severity} severity, confidence {confidence}. {recommended_action}"),
        ))
    db.flush()
    logger.info("a4_triage", extra={"alert": str(alert.id), "verdict": verdict,
                                    "backend": result.backend})
    return finding


def _recommend(verdict: str, alert: Alert, kind: str, entity: str, duplicate_of: str | None) -> str:
    if duplicate_of:
        return f"Likely duplicate of an earlier finding; link to it and confirm no new scope for {kind} {entity}."
    if verdict == "malicious":
        bits = []
        if alert.host:
            bits.append(f"isolate host {alert.host}")
        if alert.user:
            bits.append(f"disable/reset account {alert.user}")
        containment = "; ".join(bits) or f"contain {kind} {entity}"
        return f"Escalate to incident response: {containment}; preserve evidence and raise severity."
    if verdict == "suspicious":
        return f"Investigate {kind} {entity}: correlate related alerts, confirm scope, and decide escalate vs close."
    return f"Monitor; if confirmed benign, add a false-positive rule for {alert.rule_slug}."


def triage_open_alerts(db: Session, *, limit: int = 25, actor_label: str = "A4") -> dict[str, Any]:
    alerts = list(db.execute(
        select(Alert).where(Alert.status == "new").order_by(Alert.created_at.desc()).limit(limit)
    ).scalars().all())
    findings = [triage_alert(db, a, actor_label=actor_label) for a in alerts]
    by_verdict: dict[str, int] = {}
    for f in findings:
        by_verdict[f.verdict] = by_verdict.get(f.verdict, 0) + 1
    return {"triaged": len(findings), "by_verdict": by_verdict,
            "gateway": gateway.gateway_status()["backend"]}
