"""Health and system/resource schemas."""

from __future__ import annotations

from pydantic import BaseModel


class HealthOut(BaseModel):
    status: str = "ok"
    version: str
    environment: str


class ReadinessComponent(BaseModel):
    name: str
    ready: bool
    detail: str | None = None


class ReadinessOut(BaseModel):
    ready: bool
    components: list[ReadinessComponent]


class ResourceUsage(BaseModel):
    cpu_percent: float
    cpu_count: int
    load_avg_1m: float | None = None
    mem_total_mb: float
    mem_used_mb: float
    mem_available_mb: float
    mem_percent: float
    disk_total_gb: float
    disk_used_gb: float
    disk_free_gb: float
    disk_percent: float


class BudgetStatus(BaseModel):
    active_profile: str
    mem_budget_mb: float
    mem_used_mb: float
    within_budget: bool
    notes: list[str] = []


class PlatformStatusOut(BaseModel):
    status: str
    resources: ResourceUsage
    budget: BudgetStatus
