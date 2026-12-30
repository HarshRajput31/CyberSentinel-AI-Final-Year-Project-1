"""AI agents (A1–A6) API schemas (Phase 09B)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class AgentInfoOut(BaseModel):
    agent_id: str
    name: str
    domain: str
    version: str
    status: str


class AgentRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    mode: str
    agents: list[Any]
    finding_count: int
    by_agent: dict[str, Any]
    by_verdict: dict[str, Any]
    correlation_count: int
    errors: list[Any]
    summary: str
    details: dict[str, Any]
    created_at: datetime


class AgentFindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    agent_id: str
    item_type: str
    item_ref: str
    verdict: str
    confidence: float
    suggested_severity: str
    features: dict[str, Any]
    rationale: str
    recommended_action: str
    evidence: list[Any]
    model_meta: dict[str, Any]
    created_at: datetime


class AnalyzeRequest(BaseModel):
    variant: str | None = None
    scan_run_id: uuid.UUID | None = None


class SweepRequest(BaseModel):
    agent_ids: list[str] | None = None            # default: all specialists A2–A6
    variant: str | None = None
