"""AI agent roster, specialist analysis, and A1 Commander orchestration (Phase 09B).

Agents are defensive analytical services: each drives its lab's approved analysis and
emits evidence-backed AgentFindings. Running an agent requires the analyst role; findings
are persisted and audited.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents import commander, registry
from app.api.deps import client_ip, require_role
from app.core.errors import AppError, NotFoundError
from app.db.models.agent import AgentFindingRow, AgentRun
from app.db.models.user import Role, User
from app.db.session import get_db
from app.schemas.agents import (
    AgentFindingOut,
    AgentInfoOut,
    AgentRunOut,
    AnalyzeRequest,
    SweepRequest,
)
from app.services import audit_service

router = APIRouter(prefix="/agents", tags=["agents"])


class _BadRequest(AppError):
    status_code = 400
    title = "Bad request"


@router.get("", response_model=list[AgentInfoOut], dependencies=[Depends(require_role(Role.viewer))])
def list_agents() -> list[AgentInfoOut]:
    return [AgentInfoOut(**r) for r in registry.roster()]


@router.get("/findings", response_model=list[AgentFindingOut], dependencies=[Depends(require_role(Role.viewer))])
def list_findings(
    db: Session = Depends(get_db), agent_id: str | None = None, verdict: str | None = None,
    limit: int = Query(100, ge=1, le=500),
) -> list[AgentFindingOut]:
    stmt = select(AgentFindingRow)
    if agent_id:
        stmt = stmt.where(AgentFindingRow.agent_id == agent_id.upper())
    if verdict:
        stmt = stmt.where(AgentFindingRow.verdict == verdict)
    rows = list(db.execute(stmt.order_by(AgentFindingRow.created_at.desc()).limit(limit)).scalars().all())
    return [AgentFindingOut.model_validate(r) for r in rows]


@router.get("/runs", response_model=list[AgentRunOut], dependencies=[Depends(require_role(Role.viewer))])
def list_runs(db: Session = Depends(get_db), limit: int = Query(25, ge=1, le=100)) -> list[AgentRunOut]:
    rows = list(db.execute(select(AgentRun).order_by(AgentRun.created_at.desc()).limit(limit)).scalars().all())
    return [AgentRunOut.model_validate(r) for r in rows]


@router.get("/runs/{run_id}", response_model=AgentRunOut, dependencies=[Depends(require_role(Role.viewer))])
def get_run(run_id: uuid.UUID, db: Session = Depends(get_db)) -> AgentRunOut:
    row = db.get(AgentRun, run_id)
    if row is None:
        raise NotFoundError("Agent run not found")
    return AgentRunOut.model_validate(row)


@router.post("/{agent_id}/analyze")
def analyze(
    agent_id: str, body: AnalyzeRequest, db: Session = Depends(get_db),
    analyst: User = Depends(require_role(Role.analyst)), ip: str = Depends(client_ip),
) -> dict:
    """Run one specialist agent (A2–A6) over its lab's analysis (analyst+)."""
    agent = registry.get(agent_id)
    if agent is None:
        raise NotFoundError(f"Unknown agent '{agent_id}' (specialists: A2–A6)")
    ctx: dict = {}
    if body.variant:
        ctx["variant"] = body.variant
    if body.scan_run_id:
        ctx["scan_run_id"] = str(body.scan_run_id)
    res = agent.run(db, ctx)
    audit_service.record(db, action="agent.analyze", actor_id=analyst.id, actor_label=analyst.username,
                         source_ip=ip, detail={"agent": agent.agent_id, "ok": res["ok"],
                                              "findings": len(res["findings"])})
    db.commit()
    return {
        "agent_id": agent.agent_id, "ok": res["ok"], "error": res["error"],
        "elapsed_s": res["elapsed_s"], "timed_out": res["timed_out"],
        "findings": [f.model_dump(mode="json") for f in res["findings"]],
    }


@router.post("/commander/sweep")
def sweep(
    body: SweepRequest, db: Session = Depends(get_db),
    analyst: User = Depends(require_role(Role.analyst)), ip: str = Depends(client_ip),
) -> dict:
    """A1 Commander orchestrates the specialist agents and correlates findings (analyst+)."""
    ctx: dict = {}
    if body.variant:
        ctx["variant"] = body.variant
    summary = commander.orchestrate(db, agent_ids=body.agent_ids, context=ctx, mode="sweep")
    audit_service.record(db, action="agent.sweep", actor_id=analyst.id, actor_label=analyst.username,
                         source_ip=ip, detail={"agents": summary["agents_dispatched"],
                                              "findings": summary["finding_count"],
                                              "correlations": summary["correlation_count"]})
    db.commit()
    return summary
