"""Identity-security scan orchestrator: run analyzers, persist, track remediation.

Analyzes a declared synthetic `Domain` plus synthetic/prerecorded Windows/Sysmon
events. Persists a scan run with its inventory snapshot, findings and risk scores,
reconciles remediation items across scans, and (optionally) forwards events to the SIEM.
"""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from app.core.logging import get_logger
from app.db.models.identity import AdGroupRow, AdUserRow, IdentityFinding, IdentityScanRun
from app.identity import auth_analysis, inventory, policy_review, remediation, risk, siem_bridge
from app.identity.schema import Domain, Finding, IdentityEvent
from app.identity.synthetic import generate_scan_data

logger = get_logger("app.identity.scan")


def run_scan(
    db: Session,
    *,
    variant: str = "baseline",
    scale: float = 1.0,
    seed: int = 1337,
    label: str | None = None,
    forward_siem: bool = True,
) -> dict[str, Any]:
    domain, events = generate_scan_data(variant, scale=scale, seed=seed)
    return scan(db, domain, events, label=label or variant, forward_siem=forward_siem)


def analyze(domain: Domain, events: list[IdentityEvent]) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    findings += inventory.audit(domain)
    findings += policy_review.review(domain)
    findings += auth_analysis.analyze(domain, events)

    pwd_score, gpo_score = policy_review.policy_grade(domain)
    posture = risk.domain_posture(password_policy_score=pwd_score, gpo_score=gpo_score, findings=findings)
    metrics = {
        "inventory": inventory.inventory_summary(domain),
        "authentication": auth_analysis.summarize(events),
        "password_policy_score": pwd_score,
        "gpo_score": gpo_score,
        "posture": posture,
        "account_risk": risk.account_risk(domain, findings),
    }
    return findings, metrics


def scan(
    db: Session,
    domain: Domain,
    events: list[IdentityEvent],
    *,
    label: str = "scan",
    forward_siem: bool = True,
) -> dict[str, Any]:
    findings, metrics = analyze(domain, events)
    by_sev = Counter(f.severity.value for f in findings)
    posture = metrics["posture"]
    risk_by_user = {r["account"]: r for r in metrics["account_risk"]}

    run = IdentityScanRun(
        label=label,
        domain_name=domain.name,
        user_count=len(domain.users),
        group_count=len(domain.groups),
        finding_count=len(findings),
        findings_by_severity=dict(by_sev),
        posture_score=posture["score"],
        posture_grade=posture["grade"],
        metrics=metrics,
    )
    db.add(run)
    db.flush()

    db.add_all(
        AdUserRow(
            scan_run_id=run.id,
            sam=u.sam,
            display_name=u.display_name,
            enabled=u.enabled,
            groups=u.groups,
            admin_count=u.admin_count,
            privileged=u.is_privileged(),
            pwd_last_set=u.pwd_last_set,
            pwd_never_expires=u.pwd_never_expires,
            last_logon=u.last_logon,
            is_service_account=u.is_service_account,
            spn=u.spn,
            risk_score=risk_by_user.get(u.sam, {}).get("risk_score", 0),
            risk_band=risk_by_user.get(u.sam, {}).get("band", "low"),
        )
        for u in domain.users
    )
    db.add_all(
        AdGroupRow(
            scan_run_id=run.id,
            name=g.name,
            privileged=g.is_privileged(),
            members=g.members,
            member_groups=g.member_groups,
            member_count=len(g.members),
        )
        for g in domain.groups
    )
    db.add_all(
        IdentityFinding(
            scan_run_id=run.id,
            finding_type=f.finding_type.value,
            severity=f.severity.value,
            title=f.title,
            description=f.description,
            target=f.target[:512],
            recommendation=f.recommendation,
            attack_tactic=f.attack_tactic,
            attack_technique=f.attack_technique,
            evidence=f.evidence,
            finding_key=f.key()[:600],
        )
        for f in findings
    )

    remediation_stats = remediation.reconcile(db, run.id, findings)
    run.finished_at = datetime.now(UTC)
    db.flush()

    summary: dict[str, Any] = {
        "scan_run_id": str(run.id),
        "label": label,
        "domain": domain.name,
        "users": len(domain.users),
        "groups": len(domain.groups),
        "events": len(events),
        "findings": len(findings),
        "findings_by_severity": dict(by_sev),
        "posture_score": posture["score"],
        "posture_grade": posture["grade"],
        "privileged_users": metrics["inventory"]["privileged_users"],
        "remediation": remediation_stats,
    }
    if forward_siem:
        siem_summary = siem_bridge.forward_to_siem(db, events)
        summary["siem"] = siem_summary.get("totals")
        summary["siem_detection"] = siem_summary.get("detection")
    logger.info("identity_scan_complete", extra={"label": label, "findings": len(findings)})
    return summary
