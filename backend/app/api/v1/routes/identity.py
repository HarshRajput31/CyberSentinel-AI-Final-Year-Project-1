"""Active Directory Security & Defense lab routes (SVC-IDENTITY, L1 / Phase 05).

Defensive, synthetic-data-only. Scans analyze a synthetic AD inventory and
synthetic/prerecorded Windows/Sysmon events; no real directory is contacted, and no
offensive technique (credential theft, privilege escalation, lateral movement) is run.
"""

from __future__ import annotations

import uuid
from collections import Counter

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import client_ip, require_role
from app.core.errors import AppError, NotFoundError
from app.db.models.identity import (
    AdGroupRow,
    AdUserRow,
    IdentityFinding,
    IdentityRemediationItem,
    IdentityScanRun,
)
from app.db.models.user import Role, User
from app.db.session import get_db
from app.identity import remediation, timeline
from app.identity.scan import run_scan
from app.identity.synthetic import generate_scan_data
from app.schemas.identity import (
    AdGroupOut,
    AdUserOut,
    FindingOut,
    RemediationItemOut,
    RemediationListOut,
    RemediationUpdate,
    ScanRequest,
    ScanRunListOut,
    ScanRunOut,
)
from app.services import audit_service

router = APIRouter(prefix="/identity", tags=["identity"])


class _BadRequest(AppError):
    status_code = 400
    title = "Bad request"


def _latest_run(db: Session) -> IdentityScanRun | None:
    return db.execute(
        select(IdentityScanRun).order_by(IdentityScanRun.started_at.desc()).limit(1)
    ).scalars().first()


@router.get("/runs", response_model=ScanRunListOut, dependencies=[Depends(require_role(Role.viewer))])
def list_runs(db: Session = Depends(get_db), limit: int = Query(50, ge=1, le=200)) -> ScanRunListOut:
    total = db.scalar(select(func.count()).select_from(IdentityScanRun)) or 0
    rows = db.execute(
        select(IdentityScanRun).order_by(IdentityScanRun.started_at.desc()).limit(limit)
    ).scalars().all()
    return ScanRunListOut(items=[ScanRunOut.model_validate(r) for r in rows], total=total)


@router.get("/runs/{scan_id}", response_model=ScanRunOut, dependencies=[Depends(require_role(Role.viewer))])
def get_run(scan_id: uuid.UUID, db: Session = Depends(get_db)) -> ScanRunOut:
    run = db.get(IdentityScanRun, scan_id)
    if run is None:
        raise NotFoundError("Scan run not found")
    return ScanRunOut.model_validate(run)


@router.get("/dashboard", dependencies=[Depends(require_role(Role.viewer))])
def dashboard(db: Session = Depends(get_db), scan_id: uuid.UUID | None = None) -> dict:
    run = _latest_run(db) if scan_id is None else db.get(IdentityScanRun, scan_id)
    if run is None:
        return {"has_data": False}
    rem_counts = dict(Counter(r.status for r in db.execute(select(IdentityRemediationItem)).scalars().all()))
    return {
        "has_data": True,
        "run": ScanRunOut.model_validate(run).model_dump(mode="json"),
        "remediation_by_status": rem_counts,
    }


@router.get(
    "/runs/{scan_id}/users", response_model=list[AdUserOut], dependencies=[Depends(require_role(Role.viewer))]
)
def list_users(
    scan_id: uuid.UUID, db: Session = Depends(get_db), privileged_only: bool = False
) -> list[AdUserOut]:
    stmt = select(AdUserRow).where(AdUserRow.scan_run_id == scan_id)
    if privileged_only:
        stmt = stmt.where(AdUserRow.privileged.is_(True))
    rows = list(db.execute(stmt).scalars().all())
    rows.sort(key=lambda r: -r.risk_score)
    return [AdUserOut.model_validate(r) for r in rows]


@router.get(
    "/runs/{scan_id}/groups", response_model=list[AdGroupOut], dependencies=[Depends(require_role(Role.viewer))]
)
def list_groups(scan_id: uuid.UUID, db: Session = Depends(get_db)) -> list[AdGroupOut]:
    rows = list(
        db.execute(select(AdGroupRow).where(AdGroupRow.scan_run_id == scan_id)).scalars().all()
    )
    rows.sort(key=lambda r: (not r.privileged, r.name))
    return [AdGroupOut.model_validate(r) for r in rows]


@router.get(
    "/runs/{scan_id}/findings", response_model=list[FindingOut], dependencies=[Depends(require_role(Role.viewer))]
)
def list_findings(
    scan_id: uuid.UUID, db: Session = Depends(get_db), severity: str | None = None, finding_type: str | None = None
) -> list[FindingOut]:
    stmt = select(IdentityFinding).where(IdentityFinding.scan_run_id == scan_id)
    if severity:
        stmt = stmt.where(IdentityFinding.severity == severity)
    if finding_type:
        stmt = stmt.where(IdentityFinding.finding_type == finding_type)
    rows = list(db.execute(stmt).scalars().all())
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    rows.sort(key=lambda r: order.get(r.severity, 9))
    return [FindingOut.model_validate(r) for r in rows]


@router.get("/runs/{scan_id}/timeline", dependencies=[Depends(require_role(Role.viewer))])
def entity_timeline(
    scan_id: uuid.UUID, entity: str = Query(..., min_length=1), db: Session = Depends(get_db)
) -> dict:
    """Identity incident timeline for one entity (user sAMAccountName or host).

    Rebuilt from the run's variant generator (deterministic) + stored findings.
    """
    run = db.get(IdentityScanRun, scan_id)
    if run is None:
        raise NotFoundError("Scan run not found")
    from app.identity.scan import analyze

    variant = run.label if run.label in ("baseline", "hardened") else "baseline"
    domain, events = generate_scan_data(variant)
    findings, _ = analyze(domain, events)
    return {"entity": entity, "timeline": timeline.timeline_for(events, findings, entity)}


@router.get("/remediation", response_model=RemediationListOut, dependencies=[Depends(require_role(Role.viewer))])
def list_remediation(db: Session = Depends(get_db), status: str | None = None) -> RemediationListOut:
    stmt = select(IdentityRemediationItem)
    if status:
        stmt = stmt.where(IdentityRemediationItem.status == status)
    rows = list(db.execute(stmt).scalars().all())
    all_rows = db.execute(select(IdentityRemediationItem)).scalars().all()
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    rows.sort(key=lambda r: order.get(r.severity, 9))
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
    """Before/after security posture comparison between two scan runs."""
    if db.get(IdentityScanRun, baseline_id) is None or db.get(IdentityScanRun, candidate_id) is None:
        raise NotFoundError("One or both scan runs were not found")
    return remediation.before_after(db, baseline_id, candidate_id)


@router.get("/regression", dependencies=[Depends(require_role(Role.viewer))])
def regression(baseline_id: uuid.UUID, candidate_id: uuid.UUID, db: Session = Depends(get_db)) -> dict:
    if db.get(IdentityScanRun, baseline_id) is None or db.get(IdentityScanRun, candidate_id) is None:
        raise NotFoundError("One or both scan runs were not found")
    return remediation.regression_check(db, baseline_id, candidate_id)


@router.post("/scan")
def scan(
    body: ScanRequest,
    db: Session = Depends(get_db),
    analyst: User = Depends(require_role(Role.analyst)),
    ip: str = Depends(client_ip),
) -> dict:
    """Run an identity-security scan over synthetic data (analyst+; synthetic data only)."""
    if not 0 < body.scale <= 5:
        raise _BadRequest("scale must be between 0 and 5")
    summary = run_scan(
        db, variant=body.variant, scale=body.scale, seed=body.seed, label=body.variant,
        forward_siem=body.forward_siem,
    )
    audit_service.record(
        db, action="identity.scan", actor_id=analyst.id, actor_label=analyst.username,
        source_ip=ip, detail={"variant": body.variant, "scale": body.scale, "findings": summary["findings"]},
    )
    db.commit()
    return summary
