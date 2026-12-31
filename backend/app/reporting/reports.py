"""Report generators (platform / lab / agent / incident) + Markdown rendering +
persistence. All figures come from actual DB records; synthetic data, confirmed findings
and unresolved issues are clearly separated.
"""

from __future__ import annotations

import json
import uuid
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.logging import get_logger
from app.db.models.agent import AgentFindingRow, AgentRun
from app.db.models.alert import Alert
from app.db.models.identity import IdentityFinding, IdentityScanRun
from app.db.models.incident import CaseNote, Incident
from app.db.models.malware import MalFinding, MalScanRun
from app.db.models.phishing import PhishFinding, PhishScanRun
from app.db.models.report import ReportRun
from app.db.models.websec import WebFinding, WebScanRun
from app.reporting import scorecard, validation
from app.siem.coverage import attack_coverage

logger = get_logger("app.reporting")

SEVERITY_LABEL = {"critical": "Critical", "high": "High", "medium": "Medium",
                  "low": "Low", "info": "Informational"}
_LAB_MODELS: dict[str, tuple[Any, Any, str]] = {
    "l1": (IdentityScanRun, IdentityFinding, "L1 · Active Directory Security & Defense"),
    "l2": (WebScanRun, WebFinding, "L2 · Web Application Security & WAF Defense"),
    "l4": (PhishScanRun, PhishFinding, "L4 · AI Phishing Detection"),
    "l5": (MalScanRun, MalFinding, "L5 · Static Malware Analysis"),
}


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _sev_counts(severities: list[str]) -> dict[str, int]:
    c = Counter(severities)
    return {SEVERITY_LABEL.get(k, k): v for k, v in c.items()}


# --------------------------------------------------------------------------- generators
def platform_report(db: Session) -> dict[str, Any]:
    mvp = scorecard.mvp_scorecard(db)
    posture = scorecard.security_posture_scorecard(db)
    matrix = validation.validation_matrix(db)
    gate = validation.release_gate(db)
    coverage = attack_coverage(db)

    # severity classification across confirmed agent findings
    agent_sevs = [r[0] for r in db.execute(select(AgentFindingRow.suggested_severity)).all()]
    severity_counts = _sev_counts(agent_sevs)

    exec_summary = (
        f"CyberSentinel AI validation: {mvp['met']}/{mvp['total']} MVP targets met; overall security "
        f"posture {posture['overall_posture']} ({posture['grade']}); "
        f"{matrix['by_status'].get('pass', 0)}/{matrix['total']} controls pass "
        f"({matrix['by_status'].get('partial', 0)} partial); release {gate['release_status']}. "
        "All data is synthetic."
    )
    remediation = _remediation_priorities(matrix, gate, mvp)
    return {
        "report_type": "platform", "title": "CyberSentinel AI — System Validation Report",
        "report_id": f"REP-{uuid.uuid4().hex[:10]}", "generated_at": _now(), "synthetic": True,
        "executive_summary": exec_summary,
        "release": gate,
        "mvp_scorecard": mvp,
        "security_posture": posture,
        "validation_matrix": matrix,
        "attack_coverage": {"tactics_covered": coverage["tactics_covered"],
                            "tactic_coverage_pct": coverage["tactic_coverage_pct"],
                            "techniques_with_rules": coverage["techniques_with_rules"],
                            "enabled_rule_count": coverage["enabled_rule_count"]},
        "severity_classification": severity_counts,
        "remediation_priorities": remediation,
    }


def _remediation_priorities(matrix: dict, gate: dict, mvp: dict) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for b in gate["blockers"]:
        out.append({"priority": "Critical", "item": b["control"], "action": "Resolve before release."})
    for ctrl in matrix["controls"]:
        if ctrl["status"] == "partial":
            out.append({"priority": "Medium", "item": ctrl["control"],
                        "action": f"Close the gap: {ctrl['evidence']}"})
    for i in mvp["items"]:
        if not i["met"]:
            out.append({"priority": "High", "item": i["target"],
                        "action": f"Meet target {i['threshold']} (actual: {i['actual']})."})
    return out


def lab_report(db: Session, lab: str) -> dict[str, Any]:
    lab = lab.lower()
    if lab == "l3":
        return _siem_lab_report(db)
    if lab not in _LAB_MODELS:
        raise KeyError(lab)
    run_model, finding_model, title = _LAB_MODELS[lab]
    run = db.execute(select(run_model).order_by(run_model.started_at.desc()).limit(1)).scalars().first()
    findings: list[Any] = []
    if run is not None:
        findings = list(db.execute(
            select(finding_model).where(finding_model.scan_run_id == run.id)).scalars().all())
    return {
        "report_type": "lab", "lab": lab.upper(), "title": f"{title} — Lab Report",
        "report_id": f"REP-{uuid.uuid4().hex[:10]}", "generated_at": _now(), "synthetic": True,
        "posture": None if run is None else {"score": run.posture_score, "grade": run.posture_grade,
                                             "run_label": getattr(run, "label", "")},
        "finding_count": len(findings),
        "severity_classification": _sev_counts([f.severity for f in findings]),
        "findings": [{"severity": SEVERITY_LABEL.get(f.severity, f.severity), "type": f.finding_type,
                      "title": f.title, "target": getattr(f, "target", "")} for f in findings[:50]],
        "note": "No scan run on this database yet." if run is None else "Confirmed findings from the latest scan.",
    }


def _siem_lab_report(db: Session) -> dict[str, Any]:
    from app.siem.coverage import security_posture
    alerts = db.scalar(select(func.count()).select_from(Alert)) or 0
    incidents = db.scalar(select(func.count()).select_from(Incident)) or 0
    sp = security_posture(db)
    return {
        "report_type": "lab", "lab": "L3", "title": "L3 · SIEM & SOC Log Monitoring — Lab Report",
        "report_id": f"REP-{uuid.uuid4().hex[:10]}", "generated_at": _now(), "synthetic": True,
        "posture": {"score": sp.get("score"), "grade": sp.get("grade")},
        "alerts": alerts, "incidents": incidents, "finding_count": alerts,
        "note": "SIEM posture + alert/incident counts from stored events.",
    }


def agent_report(db: Session, agent_id: str) -> dict[str, Any]:
    from app.agents.registry import COMMANDER_INFO, SPECIALISTS
    agent_id = agent_id.upper()
    info = COMMANDER_INFO if agent_id == "A1" else (
        SPECIALISTS[agent_id].info() if agent_id in SPECIALISTS else None)
    if info is None:
        raise KeyError(agent_id)
    findings = list(db.execute(
        select(AgentFindingRow).where(AgentFindingRow.agent_id == agent_id)).scalars().all())
    with_evidence = sum(1 for f in findings if f.evidence)
    verdicts = dict(Counter(f.verdict for f in findings))
    confs = [f.confidence for f in findings]
    runs = None
    if agent_id == "A1":
        runs = db.scalar(select(func.count()).select_from(AgentRun)) or 0
    return {
        "report_type": "agent", "agent_id": agent_id, "title": f"{info['name']} ({agent_id}) — Agent Report",
        "report_id": f"REP-{uuid.uuid4().hex[:10]}", "generated_at": _now(), "synthetic": True,
        "domain": info["domain"], "status": info["status"],
        "finding_count": len(findings), "verdicts": verdicts,
        "evidence_coverage_pct": round(100 * with_evidence / len(findings), 1) if findings else 0.0,
        "avg_confidence": round(sum(confs) / len(confs), 3) if confs else 0.0,
        "orchestration_runs": runs,
        "severity_classification": _sev_counts([f.suggested_severity for f in findings]),
    }


def incident_report(db: Session, incident_id: uuid.UUID) -> dict[str, Any]:
    incident = db.get(Incident, incident_id)
    if incident is None:
        raise KeyError(str(incident_id))
    alerts = list(db.execute(select(Alert).where(Alert.incident_id == incident_id)).scalars().all())
    agent_findings = list(db.execute(
        select(AgentFindingRow).where(AgentFindingRow.incident_id == incident_id)).scalars().all())
    notes = list(db.execute(select(CaseNote).where(CaseNote.incident_id == incident_id)).scalars().all())
    by_source = dict(Counter(a.rule_slug for a in alerts))
    evidence_refs = [{"type": "alert", "id": str(a.id), "rule": a.rule_slug, "severity": a.severity,
                      "entity": a.source_ip or a.user or a.host} for a in alerts[:50]]
    for f in agent_findings:
        evidence_refs.extend(f.evidence or [])
    return {
        "report_type": "incident", "title": f"Incident {incident.key} — Investigation Report",
        "report_id": f"REP-{uuid.uuid4().hex[:10]}", "generated_at": _now(), "synthetic": True,
        "incident": {"key": incident.key, "title": incident.title, "severity": incident.severity,
                     "status": incident.status, "correlation_key": incident.correlation_key,
                     "attack_techniques": incident.attack_techniques},
        "alert_count": len(alerts), "alerts_by_rule": by_source,
        "severity_classification": _sev_counts([a.severity for a in alerts]),
        "agent_findings": [{"agent": f.agent_id, "verdict": f.verdict, "confidence": f.confidence,
                            "recommended_action": f.recommended_action} for f in agent_findings],
        "evidence_references": evidence_refs,
        "case_notes": [{"author": n.author_label, "body": n.body} for n in notes][:50],
    }


# --------------------------------------------------------------------------- markdown
def to_markdown(report: dict[str, Any]) -> str:
    lines = [f"# {report.get('title', 'Report')}", ""]
    lines.append(f"- Report ID: `{report.get('report_id', '')}`")
    lines.append(f"- Generated: {report.get('generated_at', '')}")
    lines.append("- Data: **synthetic** (CyberSentinel Enterprise lab)")
    lines.append("")
    if report.get("executive_summary"):
        lines += ["## Executive summary", "", report["executive_summary"], ""]
    if "release" in report:
        rel = report["release"]
        lines += ["## Release readiness", "", f"**Status: {rel['release_status'].upper()}** — {rel['note']}", ""]
        if rel["blockers"]:
            lines += ["Blockers:"] + [f"- {b['control']} ({b['severity']})" for b in rel["blockers"]] + [""]
        if rel["caveats"]:
            lines += ["Caveats:"] + [f"- {c['control']}" for c in rel["caveats"]] + [""]
    if "mvp_scorecard" in report:
        lines += ["## MVP scorecard", "", "| Target | Threshold | Actual | Met |", "|---|---|---|---|"]
        for i in report["mvp_scorecard"]["items"]:
            lines.append(f"| {i['target']} | {i['threshold']} | {i['actual']} | {'✅' if i['met'] else '❌'} |")
        lines.append("")
    if "security_posture" in report:
        sp = report["security_posture"]
        lines += ["## Security posture", "", f"Overall: **{sp['overall_posture']} ({sp['grade']})**", ""]
        lines += ["| Lab | Score | Grade |", "|---|---|---|"]
        for lab, v in sp["labs"].items():
            lines.append(f"| {lab} {v['title']} | {v.get('posture_score')} | {v.get('posture_grade')} |")
        lines.append("")
    if "validation_matrix" in report:
        lines += ["## Security control validation", "", "| Control | Category | Status | Evidence |",
                  "|---|---|---|---|"]
        for c in report["validation_matrix"]["controls"]:
            lines.append(f"| {c['control']} | {c['category']} | {c['status']} | {c['evidence']} |")
        lines.append("")
    if "attack_coverage" in report:
        ac = report["attack_coverage"]
        lines += ["## MITRE ATT&CK coverage", "",
                  f"- Tactics covered: {len(ac['tactics_covered'])} ({ac['tactic_coverage_pct']}%)",
                  f"- Techniques with rules: {ac['techniques_with_rules']}",
                  f"- Enabled rules: {ac['enabled_rule_count']}", ""]
    if report.get("severity_classification"):
        lines += ["## Severity classification", ""]
        for k, v in report["severity_classification"].items():
            lines.append(f"- {k}: {v}")
        lines.append("")
    if report.get("remediation_priorities"):
        lines += ["## Remediation priorities", "", "| Priority | Item | Action |", "|---|---|---|"]
        for r in report["remediation_priorities"]:
            lines.append(f"| {r['priority']} | {r['item']} | {r['action']} |")
        lines.append("")
    if report.get("findings"):
        lines += ["## Findings (confirmed)", "", "| Severity | Type | Title |", "|---|---|---|"]
        for f in report["findings"]:
            lines.append(f"| {f['severity']} | {f['type']} | {f['title']} |")
        lines.append("")
    if report.get("evidence_references"):
        lines += ["## Evidence references", ""]
        for e in report["evidence_references"][:30]:
            lines.append(f"- {json.dumps(e, default=str)}")
        lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------- persistence
def generate(db: Session, report_type: str, *, params: dict[str, Any] | None = None) -> dict[str, Any]:
    params = params or {}
    if report_type == "platform":
        return platform_report(db)
    if report_type == "lab":
        return lab_report(db, params["lab"])
    if report_type == "agent":
        return agent_report(db, params["agent_id"])
    if report_type == "incident":
        return incident_report(db, uuid.UUID(str(params["incident_id"])))
    raise ValueError(f"unknown report_type '{report_type}'")


def _write_exports(report: dict[str, Any]) -> tuple[str, str]:
    base_dir = Path(getattr(settings, "reports_generated_dir", "") or "/tmp/reports_generated")
    rid = report.get("report_id", uuid.uuid4().hex[:10])
    try:
        base_dir.mkdir(parents=True, exist_ok=True)
        json_path = base_dir / f"{rid}.json"
        md_path = base_dir / f"{rid}.md"
        json_path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
        md_path.write_text(to_markdown(report), encoding="utf-8")
        return str(md_path), str(json_path)
    except OSError as exc:  # non-fatal: the DB row is the system of record
        logger.warning("report_export_failed", extra={"error": str(exc)})
        return "", ""


def generate_and_persist(
    db: Session, report_type: str, *, params: dict[str, Any] | None = None,
    created_by: uuid.UUID | None = None,
) -> ReportRun:
    report = generate(db, report_type, params=params)
    md_path, json_path = _write_exports(report)
    row = ReportRun(
        report_type=report_type, title=report.get("title", ""), params=params or {},
        document=report, severity_counts=report.get("severity_classification", {}),
        release_status=(report.get("release", {}) or {}).get("release_status", ""),
        md_path=md_path, json_path=json_path, created_by=created_by,
    )
    db.add(row)
    db.flush()
    logger.info("report_generated", extra={"type": report_type, "id": report.get("report_id")})
    return row
