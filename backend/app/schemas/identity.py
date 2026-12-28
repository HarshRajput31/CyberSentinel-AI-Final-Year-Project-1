"""Identity security lab API schemas (SVC-IDENTITY, Phase 05)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ScanRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    label: str
    domain_name: str
    started_at: datetime
    finished_at: datetime | None
    user_count: int
    group_count: int
    finding_count: int
    findings_by_severity: dict[str, int]
    posture_score: int
    posture_grade: str
    metrics: dict[str, Any]


class ScanRunListOut(BaseModel):
    items: list[ScanRunOut]
    total: int


class AdUserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    sam: str
    display_name: str
    enabled: bool
    groups: list[str]
    admin_count: bool
    privileged: bool
    pwd_last_set: datetime | None
    pwd_never_expires: bool
    last_logon: datetime | None
    is_service_account: bool
    spn: str | None
    risk_score: int
    risk_band: str


class AdGroupOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    name: str
    privileged: bool
    members: list[str]
    member_groups: list[str]
    member_count: int


class FindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    finding_type: str
    severity: str
    title: str
    description: str
    target: str
    recommendation: str
    attack_tactic: str
    attack_technique: str
    evidence: dict[str, Any]
    finding_key: str
    created_at: datetime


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
    variant: str = Field(default="baseline", pattern="^(baseline|hardened)$")
    scale: float = 1.0
    seed: int = 1337
    forward_siem: bool = True


class RemediationUpdate(BaseModel):
    status: str | None = Field(default=None, pattern="^(open|in_progress|resolved)$")
    owner: str | None = None
    notes: str | None = None
