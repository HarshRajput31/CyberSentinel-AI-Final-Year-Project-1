"""SIEM analytics & operations: stats, coverage, posture, IOC analysis, generate."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import client_ip, require_role
from app.core.errors import AppError
from app.db.models.user import Role, User
from app.db.session import get_db
from app.schemas.siem import GenerateRequest
from app.services import audit_service
from app.siem import coverage, enrichment
from app.siem.correlation import correlate
from app.siem.detection.engine import run_detection
from app.siem.detection.loader import sync_rules
from app.siem.pipeline import process_bundle
from app.siem.synthetic import count_events, generate

router = APIRouter(prefix="/siem", tags=["siem"])


class _BadRequest(AppError):
    status_code = 400
    title = "Bad request"


@router.get("/stats", dependencies=[Depends(require_role(Role.viewer))])
def stats(db: Session = Depends(get_db)) -> dict:
    return coverage.siem_stats(db)


@router.get("/coverage", dependencies=[Depends(require_role(Role.viewer))])
def attack_coverage(db: Session = Depends(get_db)) -> dict:
    return coverage.attack_coverage(db)


@router.get("/posture", dependencies=[Depends(require_role(Role.viewer))])
def posture(db: Session = Depends(get_db)) -> dict:
    return coverage.security_posture(db)


@router.get("/ioc", dependencies=[Depends(require_role(Role.viewer))])
def ioc(
    db: Session = Depends(get_db),
    type: str = Query(..., pattern="^(ip|url|domain)$"),
    value: str = Query(..., min_length=1),
) -> dict:
    return enrichment.analyze_ioc(db, type, value)


@router.post("/correlate", dependencies=[Depends(require_role(Role.analyst))])
def run_correlation(db: Session = Depends(get_db)) -> dict:
    return correlate(db)


@router.post("/detect", dependencies=[Depends(require_role(Role.analyst))])
def run_detect(db: Session = Depends(get_db)) -> dict:
    result = run_detection(db)
    return result.model_dump()


@router.post("/generate")
def generate_synthetic(
    body: GenerateRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_role(Role.admin)),
    ip: str = Depends(client_ip),
) -> dict:
    """Generate synthetic logs and run the full pipeline (admin; synthetic data only)."""
    if not 0 < body.scale <= 5:
        raise _BadRequest("scale must be between 0 and 5")
    sync_rules(db)
    bundle = generate(scale=body.scale, seed=body.seed)
    total = count_events(bundle)
    summary = process_bundle(db, bundle)
    audit_service.record(
        db, action="siem.generate", actor_id=admin.id, actor_label=admin.username,
        source_ip=ip, detail={"scale": body.scale, "generated": total},
    )
    summary["generated_raw"] = total
    return summary
