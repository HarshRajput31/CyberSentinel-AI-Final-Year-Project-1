"""Web-security scan orchestrator: run every analyzer, persist results, track remediation.

A scan analyzes a declared `AppProfile` plus a set of synthetic HTTP transactions and
masking test cases. It persists a `WebScanRun` with its transactions, API inventory,
findings and masking results, reconciles remediation items across scans, and
(optionally) forwards the traffic into the central SIEM.
"""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime
from typing import Any

from sqlalchemy.orm import Session

from app.core.logging import get_logger
from app.db.models.websec import (
    HttpTransactionRow,
    WebApiEndpoint,
    WebFinding,
    WebMaskingResult,
    WebScanRun,
)
from app.websec import anomaly, config_review, http_analysis, masking, remediation, siem_bridge, waf
from app.websec import posture as posture_mod
from app.websec.schema import OWASP, AppProfile, Finding, HttpTransaction, MaskingCase
from app.websec.synthetic import generate_scan_data

logger = get_logger("app.websec.scan")


def run_scan(
    db: Session,
    *,
    variant: str = "baseline",
    scale: float = 1.0,
    seed: int = 1337,
    label: str | None = None,
    forward_siem: bool = True,
) -> dict[str, Any]:
    """Generate synthetic data for a variant and scan it."""
    profile, txns, cases = generate_scan_data(variant, scale=scale, seed=seed)
    return scan(db, profile, txns, cases, label=label or variant, forward_siem=forward_siem)


def _analyze(
    profile: AppProfile, txns: list[HttpTransaction], cases: list[MaskingCase]
) -> tuple[list[Finding], list[dict[str, Any]], dict[str, Any]]:
    """Run all analyzers. Returns (findings, masking_results, metrics)."""
    findings: list[Finding] = []
    findings += config_review.review_headers(profile, txns)
    findings += config_review.review_tls(profile)
    findings += config_review.review_session(profile)
    findings += config_review.review_authz(profile, txns)
    findings += anomaly.detect_anomalies(txns)
    findings += waf.false_positive_findings(txns)

    masking_results, masking_findings = masking.validate_masking(cases)
    findings += masking_findings
    sensitive_paths = {e.path for e in profile.endpoints if e.sensitive}
    findings += masking.detect_exposure(txns, sensitive_paths)

    hdr_score, hdr_grade = config_review.header_grade(profile, txns)
    tls_score, tls_grade = config_review.tls_grade(profile)
    mask_rate = masking.masking_pass_rate(masking_results)
    waf_summary = waf.classify(txns)
    recall = waf_summary["effectiveness"]["recall"]
    recall_pct = recall * 100 if recall is not None else None

    posture = posture_mod.score(
        header_score=hdr_score,
        tls_score=tls_score,
        masking_pass_rate=mask_rate,
        waf_recall_pct=recall_pct,
        findings=findings,
    )
    metrics = {
        "headers": {"score": hdr_score, "grade": hdr_grade},
        "tls": {"score": tls_score, "grade": tls_grade},
        "masking_pass_rate": mask_rate,
        "waf": waf_summary,
        "errors": http_analysis.error_monitoring(txns),
        "posture": posture,
    }
    return findings, masking_results, metrics


def scan(
    db: Session,
    profile: AppProfile,
    txns: list[HttpTransaction],
    cases: list[MaskingCase],
    *,
    label: str = "scan",
    forward_siem: bool = True,
) -> dict[str, Any]:
    findings, masking_results, metrics = _analyze(profile, txns, cases)
    inventory = http_analysis.build_inventory(profile, txns)
    by_sev = Counter(f.severity.value for f in findings)
    posture = metrics["posture"]

    run = WebScanRun(
        label=label,
        profile_name=profile.name,
        transaction_count=len(txns),
        endpoint_count=len(inventory),
        finding_count=len(findings),
        findings_by_severity=dict(by_sev),
        posture_score=posture["score"],
        posture_grade=posture["grade"],
        metrics=metrics,
    )
    db.add(run)
    db.flush()  # assign run.id

    db.add_all(
        HttpTransactionRow(
            scan_run_id=run.id,
            event_time=t.event_time,
            method=t.method,
            path=t.path[:4000],
            endpoint=t.endpoint_template()[:512],
            status=t.status,
            src_ip=t.src_ip,
            user=t.user,
            req_bytes=t.req_bytes,
            resp_bytes=t.resp_bytes,
            duration_ms=t.duration_ms,
            waf_decision=t.waf_decision,
            waf_rule=t.waf_rule,
            attack_type=t.attack_type,
            is_attack=t.is_attack,
            req_headers=t.req_headers,
            resp_headers=t.resp_headers,
        )
        for t in txns
    )
    db.add_all(
        WebApiEndpoint(
            scan_run_id=run.id,
            method=row["method"],
            path=row["path"][:512],
            auth_required=row["auth_required"],
            sensitive=row["sensitive"],
            hits=row["hits"],
            error_count=row["error_count"],
            statuses=row["statuses"],
            first_seen=row["first_seen"],
            last_seen=row["last_seen"],
        )
        for row in inventory
    )
    db.add_all(
        WebFinding(
            scan_run_id=run.id,
            finding_type=f.finding_type.value,
            severity=f.severity.value,
            title=f.title,
            description=f.description,
            target=f.target[:512],
            url=f.url,
            recommendation=f.recommendation,
            owasp=OWASP.get(f.finding_type, ""),
            evidence=f.evidence,
            finding_key=f.key()[:600],
        )
        for f in findings
    )
    db.add_all(
        WebMaskingResult(
            scan_run_id=run.id,
            case_id=r["case_id"],
            field=r["field"],
            should_mask=r["should_mask"],
            leaked=r["leaked"],
            masked_present=r["masked_present"],
            passed=r["passed"],
        )
        for r in masking_results
    )

    remediation_stats = remediation.reconcile(db, run.id, findings)
    run.finished_at = datetime.now(UTC)
    db.flush()

    summary: dict[str, Any] = {
        "scan_run_id": str(run.id),
        "label": label,
        "profile": profile.name,
        "transactions": len(txns),
        "endpoints": len(inventory),
        "findings": len(findings),
        "findings_by_severity": dict(by_sev),
        "posture_score": posture["score"],
        "posture_grade": posture["grade"],
        "masking_pass_rate": metrics["masking_pass_rate"],
        "remediation": remediation_stats,
    }
    if forward_siem:
        siem_summary = siem_bridge.forward_to_siem(db, txns)
        summary["siem"] = siem_summary.get("totals")
        summary["siem_detection"] = siem_summary.get("detection")
    logger.info("websec_scan_complete", extra={"label": label, "findings": len(findings)})
    return summary
