"""Platform status & resource monitoring (NFR-001/007). Under /api/v1."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from app.api.deps import require_role
from app.db.models.user import Role
from app.schemas.system import PlatformStatusOut, ResourceUsage
from app.services import monitoring

router = APIRouter(prefix="/platform", tags=["platform"])


@router.get("/status", response_model=PlatformStatusOut, dependencies=[Depends(require_role(Role.viewer))])
def platform_status() -> PlatformStatusOut:
    usage = monitoring.sample_resources()
    budget = monitoring.budget_status(usage)
    status = "ok" if budget.within_budget else "degraded"
    return PlatformStatusOut(status=status, resources=usage, budget=budget)


@router.get("/resources", response_model=ResourceUsage, dependencies=[Depends(require_role(Role.viewer))])
def resources() -> ResourceUsage:
    return monitoring.sample_resources()
