"""Enterprise Digital Twin API schemas (SVC-TWIN, Phase 08)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class EmployeeOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    emp_id: str
    first_name: str
    last_name: str
    username: str
    upn: str
    email: str
    department: str
    title: str
    workstation: str
    manager_id: str | None
    is_privileged: bool


class AssetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    asset_id: str
    name: str
    asset_type: str
    classification: str
    segment: str
    ip: str | None
    os_or_service: str
    owner_emp_id: str | None
    description: str


class PolicyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    policy_id: str
    name: str
    category: str
    statement: str


class AdminAccountOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    sam: str
    upn: str
    scope: str
    owner_emp_id: str | None
    description: str


class ScenarioOut(BaseModel):
    scenario_id: str
    name: str
    description: str
    attack_techniques: list[str]
    entities: dict[str, Any]
    source_types: list[str]
    event_count: int
    lab_scans: list[str]


class ScenarioRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    scenario_id: str
    scenario_name: str
    mode: str
    event_count: int
    alert_count: int
    incident_count: int
    primary_incident_id: uuid.UUID | None
    details: dict[str, Any]
    created_at: datetime


# --- request bodies ---
class ReplayRequest(BaseModel):
    mode: str = Field(default="events", pattern="^(events|full)$")


class SeedRequest(BaseModel):
    force: bool = False
    seed: int = 20261220
