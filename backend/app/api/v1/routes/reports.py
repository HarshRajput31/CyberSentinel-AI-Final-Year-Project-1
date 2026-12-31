"""Reporting & validation routes (Phase 10).

Read endpoints (viewer) compute reports live from the database; generation (analyst)
persists a timestamped, uniquely-identified report and exports Markdown + JSON to the
git-ignored reports/generated/ dir. All report access is role-gated and audited on write.
Everything is synthetic; reports separate synthetic data, confirmed findings and
unresolved issues.
"""

from __future__ import annotations

import json
import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import client_ip, require_role
from app.core.errors import AppError, NotFoundError
from app.db.models.report import ReportRun
from app.db.models.user import Role, User
from app.db.session import get_db
from app.reporting import reports, scorecard, validation
from app.schemas.reports import GenerateRequest, ReportRunDetailOut, ReportRunOut
from app.services import audit_service

router = APIRouter(prefix="/reports", tags=["reports"])


class _BadRequest(AppError):
    status_code = 400
    title = "Bad request"


# ---- live computed reports (viewer) ----
@router.get("/validation", dependencies=[Depends(require_role(Role.viewer))])
def validation_report(db: Session = Depends(get_db)) -> dict:
    return reports.platform_report(db)


@router.get("/scorecard", dependencies=[Depends(require_role(Role.viewer))])
def scorecard_report(db: Session = Depends(get_db)) -> dict:
    return {"mvp": scorecard.mvp_scorecard(db), "security_posture": scorecard.security_posture_scorecard(db),
            "release": validation.release_gate(db)}


@router.get("/attack-coverage", dependencies=[Depends(require_role(Role.viewer))])
def attack_coverage_report(db: Session = Depends(get_db)) -> dict:
    from app.siem.coverage import attack_coverage
    return attack_coverage(db)


@router.get("/labs/{lab}", dependencies=[Depends(require_role(Role.viewer))])
def lab_report(lab: str, db: Session = Depends(get_db)) -> dict:
    try:
        return reports.lab_report(db, lab)
    except KeyError as exc:
        raise NotFoundError(f"Unknown lab '{lab}' (expected L1–L5)") from exc


@router.get("/agents/{agent_id}", dependencies=[Depends(require_role(Role.viewer))])
def agent_report(agent_id: str, db: Session = Depends(get_db)) -> dict:
    try:
        return reports.agent_report(db, agent_id)
    except KeyError as exc:
        raise NotFoundError(f"Unknown agent '{agent_id}' (expected A1–A6)") from exc


@router.get("/incidents/{incident_id}", dependencies=[Depends(require_role(Role.viewer))])
def incident_report(incident_id: uuid.UUID, db: Session = Depends(get_db)) -> dict:
    try:
        return reports.incident_report(db, incident_id)
    except KeyError as exc:
        raise NotFoundError("Incident not found") from exc


# ---- generated (persisted) reports ----
@router.get("/runs", response_model=list[ReportRunOut], dependencies=[Depends(require_role(Role.viewer))])
def list_runs(
    db: Session = Depends(get_db), report_type: str | None = None, limit: int = Query(50, ge=1, le=200)
) -> list[ReportRunOut]:
    stmt = select(ReportRun)
    if report_type:
        stmt = stmt.where(ReportRun.report_type == report_type)
    rows = list(db.execute(stmt.order_by(ReportRun.created_at.desc()).limit(limit)).scalars().all())
    return [ReportRunOut.model_validate(r) for r in rows]


@router.get("/runs/{run_id}", response_model=ReportRunDetailOut, dependencies=[Depends(require_role(Role.viewer))])
def get_run(run_id: uuid.UUID, db: Session = Depends(get_db)) -> ReportRunDetailOut:
    row = db.get(ReportRun, run_id)
    if row is None:
        raise NotFoundError("Report not found")
    return ReportRunDetailOut.model_validate(row)


@router.get("/runs/{run_id}/export", dependencies=[Depends(require_role(Role.viewer))])
def export_run(
    run_id: uuid.UUID, fmt: str = Query("md", pattern="^(md|json)$"), db: Session = Depends(get_db),
    viewer: User = Depends(require_role(Role.viewer)), ip: str = Depends(client_ip),
) -> dict:
    row = db.get(ReportRun, run_id)
    if row is None:
        raise NotFoundError("Report not found")
    content = json.dumps(row.document, indent=2, default=str) if fmt == "json" else reports.to_markdown(row.document)
    audit_service.record(db, action="report.export", actor_id=viewer.id, actor_label=viewer.username,
                         source_ip=ip, detail={"report": str(run_id), "format": fmt})
    db.commit()
    return {"report_id": str(run_id), "format": fmt, "filename": f"{row.title or 'report'}.{fmt}",
            "content": content}


@router.post("/generate")
def generate_report(
    body: GenerateRequest, db: Session = Depends(get_db),
    analyst: User = Depends(require_role(Role.analyst)), ip: str = Depends(client_ip),
) -> dict:
    """Generate + persist a report (analyst+); exports Markdown + JSON to reports/generated/."""
    params: dict = {}
    if body.report_type == "lab":
        if not body.lab:
            raise _BadRequest("lab is required for a lab report")
        params["lab"] = body.lab
    elif body.report_type == "agent":
        if not body.agent_id:
            raise _BadRequest("agent_id is required for an agent report")
        params["agent_id"] = body.agent_id
    elif body.report_type == "incident":
        if not body.incident_id:
            raise _BadRequest("incident_id is required for an incident report")
        params["incident_id"] = str(body.incident_id)
    try:
        row = reports.generate_and_persist(db, body.report_type, params=params, created_by=analyst.id)
    except (KeyError, ValueError) as exc:
        raise _BadRequest(f"could not generate report: {exc}") from exc
    audit_service.record(db, action="report.generate", actor_id=analyst.id, actor_label=analyst.username,
                         source_ip=ip, detail={"type": body.report_type, "report_run": str(row.id)})
    db.commit()
    return {"report_run_id": str(row.id), "report_type": row.report_type, "title": row.title,
            "release_status": row.release_status, "exported": {"md": bool(row.md_path), "json": bool(row.json_path)},
            "document": row.document}
