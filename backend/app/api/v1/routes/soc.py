"""A4 SOC Intelligence Analyst + SVC-LLM gateway routes (Phase 09).

Deterministic triage (enrich + de-duplicate + suggest severity/verdict/next action)
with an SVC-LLM rationale. LLM egress happens only when the gateway is enabled with a
server-side key; otherwise a deterministic offline rationale is used.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.agents import soc_analyst
from app.api.deps import client_ip, require_role
from app.core.errors import NotFoundError
from app.db.models.agent import AgentFindingRow
from app.db.models.alert import Alert
from app.db.models.user import Role, User
from app.db.session import get_db
from app.llm import gateway
from app.schemas.soc import AgentFindingOut, GatewayStatusOut, TriageBatchRequest, TriageRequest
from app.services import audit_service

router = APIRouter(prefix="/soc", tags=["soc"])


@router.get("/gateway", response_model=GatewayStatusOut, dependencies=[Depends(require_role(Role.viewer))])
def gateway_status() -> GatewayStatusOut:
    return GatewayStatusOut(**gateway.gateway_status())


@router.get("/findings", response_model=list[AgentFindingOut], dependencies=[Depends(require_role(Role.viewer))])
def list_findings(
    db: Session = Depends(get_db), verdict: str | None = None, limit: int = Query(100, ge=1, le=500)
) -> list[AgentFindingOut]:
    stmt = select(AgentFindingRow).where(AgentFindingRow.agent_id == "A4")
    if verdict:
        stmt = stmt.where(AgentFindingRow.verdict == verdict)
    rows = list(db.execute(stmt.order_by(AgentFindingRow.created_at.desc()).limit(limit)).scalars().all())
    return [AgentFindingOut.model_validate(r) for r in rows]


@router.get("/findings/{finding_id}", response_model=AgentFindingOut, dependencies=[Depends(require_role(Role.viewer))])
def get_finding(finding_id: uuid.UUID, db: Session = Depends(get_db)) -> AgentFindingOut:
    row = db.get(AgentFindingRow, finding_id)
    if row is None:
        raise NotFoundError("Finding not found")
    return AgentFindingOut.model_validate(row)


@router.post("/triage")
def triage(
    body: TriageRequest, db: Session = Depends(get_db),
    analyst: User = Depends(require_role(Role.analyst)), ip: str = Depends(client_ip),
) -> dict:
    """A4 triages one alert (analyst+)."""
    alert = db.get(Alert, body.alert_id)
    if alert is None:
        raise NotFoundError("Alert not found")
    finding = soc_analyst.triage_alert(db, alert)
    audit_service.record(db, action="soc.triage", actor_id=analyst.id, actor_label=analyst.username,
                         source_ip=ip, detail={"alert": str(alert.id), "verdict": finding.verdict,
                                              "backend": finding.model_meta.get("backend")})
    db.commit()
    return finding.model_dump(mode="json")


@router.post("/triage-batch")
def triage_batch(
    body: TriageBatchRequest, db: Session = Depends(get_db),
    analyst: User = Depends(require_role(Role.analyst)), ip: str = Depends(client_ip),
) -> dict:
    """A4 triages up to `limit` new alerts (analyst+)."""
    summary = soc_analyst.triage_open_alerts(db, limit=body.limit)
    audit_service.record(db, action="soc.triage_batch", actor_id=analyst.id, actor_label=analyst.username,
                         source_ip=ip, detail=summary)
    db.commit()
    return summary
