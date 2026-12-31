"""Live telemetry + monitoring-mode API schemas."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class ModeUpdate(BaseModel):
    mode: str = Field(pattern="^(live|demo|hybrid)$")


class LiveIngestRequest(BaseModel):
    source_type: str
    collector: str = "collector"
    records: list[Any] = Field(default_factory=list)
