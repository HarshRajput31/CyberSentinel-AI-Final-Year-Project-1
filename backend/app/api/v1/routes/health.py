"""Health & readiness endpoints (FR-006). Public, mounted at app root."""

from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from app import __version__
from app.core.config import settings
from app.db.session import check_db_connection
from app.schemas.system import HealthOut, ReadinessComponent, ReadinessOut

router = APIRouter(tags=["health"])


@router.get("/healthz", response_model=HealthOut)
def healthz() -> HealthOut:
    """Liveness: the process is up. Does not touch dependencies."""
    return HealthOut(status="ok", version=__version__, environment=settings.environment)


@router.get("/readyz")
def readyz() -> JSONResponse:
    """Readiness: dependencies usable. Returns 503 if any required component is down."""
    db_ok = check_db_connection()
    components = [
        ReadinessComponent(name="database", ready=db_ok, detail=None if db_ok else "unreachable"),
    ]
    ready = all(c.ready for c in components)
    out = ReadinessOut(ready=ready, components=components)
    return JSONResponse(status_code=200 if ready else 503, content=out.model_dump())
