"""SIEM API schemas (events, rules, alerts, incidents)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    event_time: datetime
    ingested_at: datetime
    data_classification: str
    collector: str
    source_type: str
    category: str
    action: str
    outcome: str
    host: str | None
    user: str | None
    source_ip: str | None
    dest_ip: str | None
    dest_port: int | None
    url: str | None
    domain: str | None
    process: str | None
    message: str
    labels: dict[str, Any]


class EventSearchOut(BaseModel):
    items: list[EventOut]
    total: int
    limit: int
    offset: int


class RuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    rule_id: str
    title: str
    description: str
    source: str
    severity: str
    enabled: bool
    attack_tactic: str | None
    attack_technique: str | None
    logsource: dict[str, Any]
    detection: dict[str, Any]
    false_positives: str


class RuleListOut(BaseModel):
    items: list[RuleOut]
    total: int


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    rule_slug: str
    event_id: uuid.UUID
    title: str
    severity: str
    status: str
    attack_tactic: str | None
    attack_technique: str | None
    event_time: datetime
    host: str | None
    user: str | None
    source_ip: str | None
    matched: dict[str, Any]
    incident_id: uuid.UUID | None
    created_at: datetime


class AlertListOut(BaseModel):
    items: list[AlertOut]
    total: int


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    seq: int
    title: str
    severity: str
    status: str
    assignee_id: uuid.UUID | None
    correlation_key: str | None
    attack_techniques: list[str]
    summary: str
    alert_count: int
    first_seen: datetime | None
    last_seen: datetime | None
    opened_at: datetime
    closed_at: datetime | None


class IncidentListOut(BaseModel):
    items: list[IncidentOut]
    total: int


class CaseNoteOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    incident_id: uuid.UUID
    author_label: str
    body: str
    created_at: datetime


class IncidentDetailOut(BaseModel):
    incident: IncidentOut
    alerts: list[AlertOut]
    notes: list[CaseNoteOut]
    timeline: list[dict[str, Any]]


# --- request bodies ---
class AlertStatusUpdate(BaseModel):
    status: str  # new | triaged | closed | false_positive


class IncidentUpdate(BaseModel):
    status: str | None = None
    assignee_id: uuid.UUID | None = None
    severity: str | None = None


class CaseNoteCreate(BaseModel):
    body: str


class RuleToggle(BaseModel):
    enabled: bool


class FalsePositiveCreate(BaseModel):
    rule_slug: str | None = None
    host: str | None = None
    user: str | None = None
    source_ip: str | None = None
    reason: str = ""


class GenerateRequest(BaseModel):
    scale: float = 1.0
    seed: int = 1337
