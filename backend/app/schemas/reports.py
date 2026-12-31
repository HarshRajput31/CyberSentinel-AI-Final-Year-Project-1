"""Reporting API schemas (Phase 10)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ReportRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    report_type: str
    title: str
    params: dict[str, Any]
    severity_counts: dict[str, Any]
    release_status: str
    md_path: str
    json_path: str
    created_by: uuid.UUID | None
    created_at: datetime


class ReportRunDetailOut(ReportRunOut):
    document: dict[str, Any]


class GenerateRequest(BaseModel):
    report_type: str = Field(pattern="^(platform|lab|agent|incident)$")
    lab: str | None = None
    agent_id: str | None = None
    incident_id: uuid.UUID | None = None
