"""Web-security lab API schemas (SVC-WEBSEC, Phase 04)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ScanRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    label: str
    profile_name: str
    started_at: datetime
    finished_at: datetime | None
    transaction_count: int
    endpoint_count: int
    finding_count: int
    findings_by_severity: dict[str, int]
    posture_score: int
    posture_grade: str
    metrics: dict[str, Any]


class ScanRunListOut(BaseModel):
    items: list[ScanRunOut]
    total: int


class TransactionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    event_time: datetime
    method: str
    path: str
    endpoint: str
    status: int
    src_ip: str | None
    user: str | None
    waf_decision: str | None
    waf_rule: str | None
    attack_type: str | None
    is_attack: bool


class TransactionListOut(BaseModel):
    items: list[TransactionOut]
    total: int
    limit: int
    offset: int


class EndpointOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    method: str
    path: str
    auth_required: bool
    sensitive: bool
    hits: int
    error_count: int
    statuses: dict[str, int]
    first_seen: datetime | None
    last_seen: datetime | None


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    finding_type: str
    severity: str
    title: str
    description: str
    target: str
    url: str | None
    recommendation: str
    owasp: str
    evidence: dict[str, Any]
    finding_key: str
    created_at: datetime


class MaskingResultOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    case_id: str
    field: str
    should_mask: bool
    leaked: bool
    masked_present: bool
    passed: bool


class RemediationItemOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    finding_key: str
    finding_type: str
    severity: str
    title: str
    target: str
    status: str
    owner: str | None
    notes: str
    opened_at: datetime
    updated_at: datetime


class RemediationListOut(BaseModel):
    items: list[RemediationItemOut]
    total: int
    by_status: dict[str, int]


# --- request bodies ---
class ScanRequest(BaseModel):
    variant: str = Field(default="baseline", pattern="^(baseline|remediated)$")
    scale: float = 1.0
    seed: int = 1337
    forward_siem: bool = True


class RemediationUpdate(BaseModel):
    status: str | None = Field(default=None, pattern="^(open|in_progress|resolved)$")
    owner: str | None = None
    notes: str | None = None
