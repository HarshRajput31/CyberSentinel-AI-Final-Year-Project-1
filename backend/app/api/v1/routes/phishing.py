"""AI Phishing Detection lab routes (SVC-PHISH, L4 / Phase 06).

Defensive, synthetic-data-only. Scans train and evaluate an explainable CPU ML
classifier over a labelled synthetic corpus; metrics are measured on a held-out,
leakage-controlled split. No email is sent, no credentials are collected, and all
identities are fictional. The awareness endpoint is a local-only simulation.
"""

from __future__ import annotations

import uuid
from collections import Counter

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import client_ip, require_role
from app.core.errors import AppError, NotFoundError
from app.db.models.phishing import (
    PhishFinding,
    PhishMessageRow,
    PhishRemediationItem,
    PhishScanRun,
)
from app.db.models.user import Role, User
from app.db.session import get_db
from app.phishing import awareness, registry, remediation
from app.phishing.scan import run_scan
from app.schemas.phishing import (
    AwarenessRequest,
    FindingOut,
    MessageOut,
    ModelVersionOut,
    RemediationItemOut,
    RemediationListOut,
    RemediationUpdate,
    ScanRequest,
    ScanRunListOut,
    ScanRunOut,
)
from app.services import audit_service

router = APIRouter(prefix="/phishing", tags=["phishing"])

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


class _BadRequest(AppError):
    status_code = 400
    title = "Bad request"


def _latest_run(db: Session) -> PhishScanRun | None:
    return db.execute(
        select(PhishScanRun).order_by(PhishScanRun.started_at.desc()).limit(1)
    ).scalars().first()


@router.get("/runs", response_model=ScanRunListOut, dependencies=[Depends(require_role(Role.viewer))])
def list_runs(db: Session = Depends(get_db), limit: int = Query(50, ge=1, le=200)) -> ScanRunListOut:
    total = db.scalar(select(func.count()).select_from(PhishScanRun)) or 0
    rows = db.execute(
        select(PhishScanRun).order_by(PhishScanRun.started_at.desc()).limit(limit)
    ).scalars().all()
    return ScanRunListOut(items=[ScanRunOut.model_validate(r) for r in rows], total=total)


@router.get("/runs/{scan_id}", response_model=ScanRunOut, dependencies=[Depends(require_role(Role.viewer))])
def get_run(scan_id: uuid.UUID, db: Session = Depends(get_db)) -> ScanRunOut:
    run = db.get(PhishScanRun, scan_id)
    if run is None:
        raise NotFoundError("Scan run not found")
    return ScanRunOut.model_validate(run)


@router.get("/dashboard", dependencies=[Depends(require_role(Role.viewer))])
def dashboard(db: Session = Depends(get_db), scan_id: uuid.UUID | None = None) -> dict:
    run = _latest_run(db) if scan_id is None else db.get(PhishScanRun, scan_id)
    if run is None:
        return {"has_data": False}
    rem_counts = dict(Counter(r.status for r in db.execute(select(PhishRemediationItem)).scalars().all()))
    monitoring = registry.performance_monitoring(db)
    return {
        "has_data": True,
        "run": ScanRunOut.model_validate(run).model_dump(mode="json"),
        "remediation_by_status": rem_counts,
        "monitoring": monitoring,
    }


@router.get(
    "/runs/{scan_id}/messages", response_model=list[MessageOut],
    dependencies=[Depends(require_role(Role.viewer))],
)
def list_messages(
    scan_id: uuid.UUID, db: Session = Depends(get_db),
    predicted: str | None = Query(None, pattern="^(phishing|legit)$"),
    test_only: bool = False, limit: int = Query(100, ge=1, le=1000),
) -> list[MessageOut]:
    stmt = select(PhishMessageRow).where(PhishMessageRow.scan_run_id == scan_id)
    if predicted:
        stmt = stmt.where(PhishMessageRow.label_pred == predicted)
    if test_only:
        stmt = stmt.where(PhishMessageRow.in_test.is_(True))
    rows = list(db.execute(stmt).scalars().all())
    rows.sort(key=lambda r: -r.score)
    return [MessageOut.model_validate(r) for r in rows[:limit]]


@router.get(
    "/runs/{scan_id}/findings", response_model=list[FindingOut],
    dependencies=[Depends(require_role(Role.viewer))],
)
def list_findings(
    scan_id: uuid.UUID, db: Session = Depends(get_db), severity: str | None = None, finding_type: str | None = None
) -> list[FindingOut]:
    stmt = select(PhishFinding).where(PhishFinding.scan_run_id == scan_id)
    if severity:
        stmt = stmt.where(PhishFinding.severity == severity)
    if finding_type:
        stmt = stmt.where(PhishFinding.finding_type == finding_type)
    rows = list(db.execute(stmt).scalars().all())
    rows.sort(key=lambda r: _SEV_ORDER.get(r.severity, 9))
    return [FindingOut.model_validate(r) for r in rows]


@router.get("/models", response_model=list[ModelVersionOut], dependencies=[Depends(require_role(Role.viewer))])
def list_models(db: Session = Depends(get_db), limit: int = Query(50, ge=1, le=200)) -> list[ModelVersionOut]:
    return [ModelVersionOut.model_validate(v) for v in registry.list_versions(db, limit=limit)]


@router.get("/remediation", response_model=RemediationListOut, dependencies=[Depends(require_role(Role.viewer))])
def list_remediation(db: Session = Depends(get_db), status: str | None = None) -> RemediationListOut:
    stmt = select(PhishRemediationItem)
    if status:
        stmt = stmt.where(PhishRemediationItem.status == status)
    rows = list(db.execute(stmt).scalars().all())
    all_rows = db.execute(select(PhishRemediationItem)).scalars().all()
    rows.sort(key=lambda r: _SEV_ORDER.get(r.severity, 9))
    by_status = dict(Counter(r.status for r in all_rows))
    return RemediationListOut(
        items=[RemediationItemOut.model_validate(r) for r in rows], total=len(rows), by_status=by_status
    )


@router.patch(
    "/remediation/{item_id}", response_model=RemediationItemOut, dependencies=[Depends(require_role(Role.analyst))]
)
def update_remediation(
    item_id: uuid.UUID, body: RemediationUpdate, db: Session = Depends(get_db)
) -> RemediationItemOut:
    item = remediation.set_status(db, item_id, status=body.status or "", owner=body.owner, notes=body.notes)
    if item is None:
        raise NotFoundError("Remediation item not found")
    db.commit()
    return RemediationItemOut.model_validate(item)


@router.get("/compare", dependencies=[Depends(require_role(Role.viewer))])
def compare(baseline_id: uuid.UUID, candidate_id: uuid.UUID, db: Session = Depends(get_db)) -> dict:
    """Before/after comparison between two scan runs."""
    if db.get(PhishScanRun, baseline_id) is None or db.get(PhishScanRun, candidate_id) is None:
        raise NotFoundError("One or both scan runs were not found")
    return remediation.before_after(db, baseline_id, candidate_id)


@router.get("/regression", dependencies=[Depends(require_role(Role.viewer))])
def regression(baseline_id: uuid.UUID, candidate_id: uuid.UUID, db: Session = Depends(get_db)) -> dict:
    if db.get(PhishScanRun, baseline_id) is None or db.get(PhishScanRun, candidate_id) is None:
        raise NotFoundError("One or both scan runs were not found")
    return remediation.regression_check(db, baseline_id, candidate_id)


@router.post("/scan")
def scan(
    body: ScanRequest,
    db: Session = Depends(get_db),
    analyst: User = Depends(require_role(Role.analyst)),
    ip: str = Depends(client_ip),
) -> dict:
    """Train + evaluate the phishing classifier over synthetic data (analyst+)."""
    if not 0 < body.scale <= 5:
        raise _BadRequest("scale must be between 0 and 5")
    summary = run_scan(
        db, variant=body.variant, scale=body.scale, seed=body.seed, label=body.variant,
        forward_siem=body.forward_siem,
    )
    audit_service.record(
        db, action="phishing.scan", actor_id=analyst.id, actor_label=analyst.username,
        source_ip=ip, detail={"variant": body.variant, "scale": body.scale, "findings": summary["findings"]},
    )
    db.commit()
    return summary


@router.post("/awareness")
def awareness_simulation(
    body: AwarenessRequest,
    db: Session = Depends(get_db),
    analyst: User = Depends(require_role(Role.analyst)),
    ip: str = Depends(client_ip),
) -> dict:
    """Local-only security-awareness simulation. No email is sent (synthetic outcomes)."""
    result = awareness.simulate_campaign(template=body.template, seed=body.seed, scale=body.scale)
    audit_service.record(
        db, action="phishing.awareness_sim", actor_id=analyst.id, actor_label=analyst.username,
        source_ip=ip, detail={"template": result["template"], "targets": result["targets"]},
    )
    db.commit()
    return result
