"""Defensive remediation tracking, regression checks and before/after reporting."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models.websec import WebFinding, WebRemediationItem
from app.websec.schema import OWASP, Finding, FindingType


def reconcile(db: Session, scan_run_id: uuid.UUID, findings: list[Finding]) -> dict[str, int]:
    """Open/refresh remediation items for current findings; resolve ones that are gone.

    Idempotent per scan: a finding that reappears reopens a resolved item; a tracked
    item absent from this scan is marked resolved against this scan.
    """
    current = {f.key(): f for f in findings}
    items = {i.finding_key: i for i in db.execute(select(WebRemediationItem)).scalars().all()}
    opened = reopened = resolved = refreshed = 0

    for key, f in current.items():
        item = items.get(key)
        if item is None:
            db.add(
                WebRemediationItem(
                    finding_key=key,
                    finding_type=f.finding_type.value,
                    severity=f.severity.value,
                    title=f.title,
                    target=f.target,
                    status="open",
                    first_scan_id=scan_run_id,
                    last_seen_scan_id=scan_run_id,
                )
            )
            opened += 1
        else:
            item.severity = f.severity.value
            item.title = f.title
            item.target = f.target
            item.last_seen_scan_id = scan_run_id
            if item.status == "resolved":
                item.status = "open"
                item.resolved_scan_id = None
                reopened += 1
            else:
                refreshed += 1

    for key, item in items.items():
        if key not in current and item.status != "resolved":
            item.status = "resolved"
            item.resolved_scan_id = scan_run_id
            resolved += 1

    db.flush()
    return {"opened": opened, "reopened": reopened, "resolved": resolved, "refreshed": refreshed}


def set_status(
    db: Session, item_id: uuid.UUID, *, status: str, owner: str | None = None, notes: str | None = None
) -> WebRemediationItem | None:
    item = db.get(WebRemediationItem, item_id)
    if item is None:
        return None
    if status in ("open", "in_progress", "resolved"):
        item.status = status
    if owner is not None:
        item.owner = owner
    if notes is not None:
        item.notes = notes
    db.flush()
    return item


def _findings_by_key(db: Session, scan_run_id: uuid.UUID) -> dict[str, WebFinding]:
    rows = db.execute(select(WebFinding).where(WebFinding.scan_run_id == scan_run_id)).scalars().all()
    return {r.finding_key: r for r in rows}


def before_after(db: Session, baseline_id: uuid.UUID, candidate_id: uuid.UUID) -> dict[str, Any]:
    """Compare two scan runs: what was fixed, what remains, what is new."""
    from app.db.models.websec import WebScanRun

    base = _findings_by_key(db, baseline_id)
    cand = _findings_by_key(db, candidate_id)
    base_run = db.get(WebScanRun, baseline_id)
    cand_run = db.get(WebScanRun, candidate_id)

    resolved = [_f(base[k]) for k in base.keys() - cand.keys()]
    introduced = [_f(cand[k]) for k in cand.keys() - base.keys()]
    remaining = [_f(cand[k]) for k in base.keys() & cand.keys()]

    base_score = base_run.posture_score if base_run else 0
    cand_score = cand_run.posture_score if cand_run else 0
    return {
        "baseline": _run_summary(base_run),
        "candidate": _run_summary(cand_run),
        "score_delta": cand_score - base_score,
        "resolved_count": len(resolved),
        "introduced_count": len(introduced),
        "remaining_count": len(remaining),
        "resolved": resolved,
        "introduced": introduced,
        "remaining": remaining,
    }


def regression_check(db: Session, baseline_id: uuid.UUID, candidate_id: uuid.UUID) -> dict[str, Any]:
    """Flag regressions: findings in the candidate that were absent in the baseline."""
    base = _findings_by_key(db, baseline_id)
    cand = _findings_by_key(db, candidate_id)
    regressions = [_f(cand[k]) for k in cand.keys() - base.keys()]
    return {
        "baseline_id": str(baseline_id),
        "candidate_id": str(candidate_id),
        "regression_count": len(regressions),
        "passed": len(regressions) == 0,
        "regressions": regressions,
    }


def _f(row: WebFinding) -> dict[str, Any]:
    return {
        "finding_key": row.finding_key,
        "finding_type": row.finding_type,
        "severity": row.severity,
        "title": row.title,
        "target": row.target,
        "owasp": row.owasp or OWASP.get(FindingType(row.finding_type), ""),
    }


def _run_summary(run: Any) -> dict[str, Any] | None:
    if run is None:
        return None
    return {
        "id": str(run.id),
        "label": run.label,
        "posture_score": run.posture_score,
        "posture_grade": run.posture_grade,
        "finding_count": run.finding_count,
        "findings_by_severity": run.findings_by_severity,
    }
