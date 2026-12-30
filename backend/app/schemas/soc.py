"""A4 SOC agent / SVC-LLM API schemas (Phase 09)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class AgentFindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    agent_id: str
    item_type: str
    item_ref: str
    alert_id: uuid.UUID | None
    incident_id: uuid.UUID | None
    verdict: str
    confidence: float
    suggested_severity: str
    features: dict[str, Any]
    rationale: str
    recommended_action: str
    evidence: list[Any]
    model_meta: dict[str, Any]
    created_at: datetime


class GatewayStatusOut(BaseModel):
    backend: str
    enabled: bool
    key_present: bool
    active: bool
    model: str
    redaction: bool
    max_prompt_chars: int
    note: str


class TriageRequest(BaseModel):
    alert_id: uuid.UUID


class TriageBatchRequest(BaseModel):
    limit: int = Field(default=25, ge=1, le=200)
