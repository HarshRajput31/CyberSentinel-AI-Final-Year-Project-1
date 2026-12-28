"""Web Application Security & WAF Defense lab routes (SVC-WEBSEC, L2 / Phase 04).

Defensive, synthetic-data-only. Scans analyze a synthetic application profile and
synthetic HTTP transactions; no external targets are ever contacted.
"""

from __future__ import annotations

import uuid
from collections import Counter

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import client_ip, require_role
from app.core.errors import AppError, NotFoundError
from app.db.models.user import Role, User
from app.db.models.websec import (
    HttpTransactionRow,
    WebApiEndpoint,
    WebFinding,
    WebMaskingResult,
    WebRemediationItem,
    WebScanRun,
)
from app.db.session import get_db
from app.schemas.websec import (
    EndpointOut,
    FindingOut,
    MaskingResultOut,
    RemediationItemOut,
    RemediationListOut,
    RemediationUpdate,
    ScanRequest,
    ScanRunListOut,
    ScanRunOut,
    TransactionListOut,
    TransactionOut,
)
from app.services import audit_service
from app.websec import remediation
from app.websec.scan import run_scan

router = APIRouter(prefix="/websec", tags=["websec"])


class _BadRequest(AppError):
    status_code = 400
    title = "Bad request"


def _latest_run(db: Session) -> WebScanRun | None:
    return db.execute(
        select(WebScanRun).order_by(WebScanRun.started_at.desc()).limit(1)
    ).scalars().first()


def _resolve_run(db: Session, scan_id: uuid.UUID | None) -> WebScanRun:
    run = db.get(WebScanRun, scan_id) if scan_id else _latest_run(db)
    if run is None:
        raise NotFoundError("No scan run found. Run a scan first.")
    return run


@router.get("/runs", response_model=ScanRunListOut, dependencies=[Depends(require_role(Role.viewer))])
def list_runs(db: Session = Depends(get_db), limit: int = Query(50, ge=1, le=200)) -> ScanRunListOut:
    total = db.scalar(select(func.count()).select_from(WebScanRun)) or 0
    rows = db.execute(
        select(WebScanRun).order_by(WebScanRun.started_at.desc()).limit(limit)
    ).scalars().all()
    return ScanRunListOut(items=[ScanRunOut.model_validate(r) for r in rows], total=total)


@router.get("/runs/{scan_id}", response_model=ScanRunOut, dependencies=[Depends(require_role(Role.viewer))])
def get_run(scan_id: uuid.UUID, db: Session = Depends(get_db)) -> ScanRunOut:
    run = db.get(WebScanRun, scan_id)
    if run is None:
        raise NotFoundError("Scan run not found")
    return ScanRunOut.model_validate(run)


@router.get("/dashboard", dependencies=[Depends(require_role(Role.viewer))])
def dashboard(db: Session = Depends(get_db), scan_id: uuid.UUID | None = None) -> dict:
    """Aggregate view for the Web Security dashboard (latest run unless scan_id given)."""
    run = _latest_run(db) if scan_id is None else db.get(WebScanRun, scan_id)
    if run is None:
        return {"has_data": False}
    rem_counts = dict(
        Counter(
            r.status for r in db.execute(select(WebRemediationItem)).scalars().all()
        )
    )
    return {
        "has_data": True,
        "run": ScanRunOut.model_validate(run).model_dump(mode="json"),
        "remediation_by_status": rem_counts,
    }


@router.get(
    "/runs/{scan_id}/transactions",
    response_model=TransactionListOut,
    dependencies=[Depends(require_role(Role.viewer))],
)
def list_transactions(
    scan_id: uuid.UUID,
    db: Session = Depends(get_db),
    attacks_only: bool = False,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> TransactionListOut:
    stmt = select(HttpTransactionRow).where(HttpTransactionRow.scan_run_id == scan_id)
    count_stmt = select(func.count()).select_from(HttpTransactionRow).where(
        HttpTransactionRow.scan_run_id == scan_id
    )
    if attacks_only:
        stmt = stmt.where(HttpTransactionRow.is_attack.is_(True))
        count_stmt = count_stmt.where(HttpTransactionRow.is_attack.is_(True))
    total = db.scalar(count_stmt) or 0
    rows = db.execute(
        stmt.order_by(HttpTransactionRow.event_time).limit(limit).offset(offset)
    ).scalars().all()
    return TransactionListOut(
        items=[TransactionOut.model_validate(r) for r in rows], total=total, limit=limit, offset=offset
    )


@router.get(
    "/runs/{scan_id}/endpoints",
    response_model=list[EndpointOut],
    dependencies=[Depends(require_role(Role.viewer))],
)
def list_endpoints(scan_id: uuid.UUID, db: Session = Depends(get_db)) -> list[EndpointOut]:
    rows = db.execute(
        select(WebApiEndpoint).where(WebApiEndpoint.scan_run_id == scan_id).order_by(WebApiEndpoint.hits.desc())
    ).scalars().all()
    return [EndpointOut.model_validate(r) for r in rows]


@router.get(
    "/runs/{scan_id}/findings",
    response_model=list[FindingOut],
    dependencies=[Depends(require_role(Role.viewer))],
)
def list_findings(
    scan_id: uuid.UUID, db: Session = Depends(get_db), severity: str | None = None, finding_type: str | None = None
) -> list[FindingOut]:
    stmt = select(WebFinding).where(WebFinding.scan_run_id == scan_id)
    if severity:
        stmt = stmt.where(WebFinding.severity == severity)
    if finding_type:
        stmt = stmt.where(WebFinding.finding_type == finding_type)
    rows = list(db.execute(stmt).scalars().all())
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    rows.sort(key=lambda r: order.get(r.severity, 9))
    return [FindingOut.model_validate(r) for r in rows]


@router.get(
    "/runs/{scan_id}/masking",
    response_model=list[MaskingResultOut],
    dependencies=[Depends(require_role(Role.viewer))],
)
def list_masking(scan_id: uuid.UUID, db: Session = Depends(get_db)) -> list[MaskingResultOut]:
    rows = db.execute(
        select(WebMaskingResult).where(WebMaskingResult.scan_run_id == scan_id).order_by(WebMaskingResult.case_id)
    ).scalars().all()
    return [MaskingResultOut.model_validate(r) for r in rows]


@router.get("/remediation", response_model=RemediationListOut, dependencies=[Depends(require_role(Role.viewer))])
def list_remediation(db: Session = Depends(get_db), status: str | None = None) -> RemediationListOut:
    stmt = select(WebRemediationItem)
    if status:
        stmt = stmt.where(WebRemediationItem.status == status)
    rows = list(db.execute(stmt).scalars().all())
    all_rows = db.execute(select(WebRemediationItem)).scalars().all()
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    rows.sort(key=lambda r: order.get(r.severity, 9))
    by_status = dict(Counter(r.status for r in all_rows))
    return RemediationListOut(
        items=[RemediationItemOut.model_validate(r) for r in rows], total=len(rows), by_status=by_status
    )


@router.patch(
    "/remediation/{item_id}",
    response_model=RemediationItemOut,
    dependencies=[Depends(require_role(Role.analyst))],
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
    """Before/after remediation report comparing two scan runs."""
    if db.get(WebScanRun, baseline_id) is None or db.get(WebScanRun, candidate_id) is None:
        raise NotFoundError("One or both scan runs were not found")
    return remediation.before_after(db, baseline_id, candidate_id)


@router.get("/regression", dependencies=[Depends(require_role(Role.viewer))])
def regression(baseline_id: uuid.UUID, candidate_id: uuid.UUID, db: Session = Depends(get_db)) -> dict:
    """Security regression check: findings present now but absent in the baseline."""
    if db.get(WebScanRun, baseline_id) is None or db.get(WebScanRun, candidate_id) is None:
        raise NotFoundError("One or both scan runs were not found")
    return remediation.regression_check(db, baseline_id, candidate_id)


@router.post("/scan")
def scan(
    body: ScanRequest,
    db: Session = Depends(get_db),
    analyst: User = Depends(require_role(Role.analyst)),
    ip: str = Depends(client_ip),
) -> dict:
    """Run a web-security scan over synthetic data (analyst+; synthetic data only)."""
    if not 0 < body.scale <= 5:
        raise _BadRequest("scale must be between 0 and 5")
    summary = run_scan(
        db, variant=body.variant, scale=body.scale, seed=body.seed, label=body.variant,
        forward_siem=body.forward_siem,
    )
    audit_service.record(
        db, action="websec.scan", actor_id=analyst.id, actor_label=analyst.username,
        source_ip=ip, detail={"variant": body.variant, "scale": body.scale, "findings": summary["findings"]},
    )
    db.commit()
    return summary
