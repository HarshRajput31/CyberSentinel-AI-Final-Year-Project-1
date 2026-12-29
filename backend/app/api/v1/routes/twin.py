"""Enterprise Digital Twin routes (SVC-TWIN, L0 / Phase 08).

Serves the canonical synthetic enterprise (CyberSentinel Enterprise, cybersentinel.test):
asset inventory, visualization graph, scenario catalog, deterministic scenario replay,
reset, and the unified cross-lab incident a scenario produces. Everything is synthetic;
no real company data is ever used. Replay is a deterministic injection of prerecorded
telemetry through the SIEM pipeline — never a live attack.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import client_ip, require_role
from app.core.errors import NotFoundError
from app.db.models.twin import (
    TwinAdminAccount,
    TwinAsset,
    TwinEmployee,
    TwinPolicy,
    TwinScenarioRun,
)
from app.db.models.user import Role, User
from app.db.session import get_db
from app.schemas.twin import (
    AdminAccountOut,
    AssetOut,
    EmployeeOut,
    PolicyOut,
    ReplayRequest,
    ScenarioOut,
    ScenarioRunOut,
    SeedRequest,
)
from app.services import audit_service
from app.twin import replay as replay_mod
from app.twin import seed as seed_mod
from app.twin.catalog import build_enterprise
from app.twin.scenarios import build_scenarios
from app.twin.schema import DOMAIN

router = APIRouter(prefix="/twin", tags=["twin"])


def _scenarios():
    return build_scenarios(build_enterprise())


@router.get("/overview", dependencies=[Depends(require_role(Role.viewer))])
def overview(db: Session = Depends(get_db)) -> dict:
    counts = {
        "employees": db.scalar(select(func.count()).select_from(TwinEmployee)) or 0,
        "assets": db.scalar(select(func.count()).select_from(TwinAsset)) or 0,
        "admins": db.scalar(select(func.count()).select_from(TwinAdminAccount)) or 0,
        "policies": db.scalar(select(func.count()).select_from(TwinPolicy)) or 0,
    }
    by_class: dict[str, int] = {
        row[0]: row[1]
        for row in db.execute(select(TwinAsset.classification, func.count()).group_by(TwinAsset.classification)).all()
    }
    by_type: dict[str, int] = {
        row[0]: row[1]
        for row in db.execute(select(TwinAsset.asset_type, func.count()).group_by(TwinAsset.asset_type)).all()
    }
    ent = build_enterprise()
    return {
        "synthetic": True,
        "name": "CyberSentinel Enterprise",
        "domain": DOMAIN,
        "seeded": counts["employees"] > 0,
        "counts": counts,
        "departments": ent.departments,
        "assets_by_classification": by_class,
        "assets_by_type": by_type,
        "scenarios_available": len(_scenarios()),
        "scenario_runs": db.scalar(select(func.count()).select_from(TwinScenarioRun)) or 0,
    }


@router.get("/employees", response_model=list[EmployeeOut], dependencies=[Depends(require_role(Role.viewer))])
def employees(
    db: Session = Depends(get_db), department: str | None = None, q: str | None = None,
    limit: int = Query(200, ge=1, le=500),
) -> list[EmployeeOut]:
    stmt = select(TwinEmployee)
    if department:
        stmt = stmt.where(TwinEmployee.department == department)
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(func.lower(TwinEmployee.username).like(like) | func.lower(TwinEmployee.email).like(like))
    rows = list(db.execute(stmt.order_by(TwinEmployee.emp_id).limit(limit)).scalars().all())
    return [EmployeeOut.model_validate(r) for r in rows]


@router.get("/assets", response_model=list[AssetOut], dependencies=[Depends(require_role(Role.viewer))])
def assets(
    db: Session = Depends(get_db), asset_type: str | None = None, classification: str | None = None,
    q: str | None = None, limit: int = Query(300, ge=1, le=1000),
) -> list[AssetOut]:
    stmt = select(TwinAsset)
    if asset_type:
        stmt = stmt.where(TwinAsset.asset_type == asset_type)
    if classification:
        stmt = stmt.where(TwinAsset.classification == classification)
    if q:
        stmt = stmt.where(func.lower(TwinAsset.name).like(f"%{q.lower()}%"))
    rows = list(db.execute(stmt.order_by(TwinAsset.asset_id).limit(limit)).scalars().all())
    return [AssetOut.model_validate(r) for r in rows]


@router.get("/policies", response_model=list[PolicyOut], dependencies=[Depends(require_role(Role.viewer))])
def policies(db: Session = Depends(get_db)) -> list[PolicyOut]:
    rows = list(db.execute(select(TwinPolicy).order_by(TwinPolicy.policy_id)).scalars().all())
    return [PolicyOut.model_validate(r) for r in rows]


@router.get("/admins", response_model=list[AdminAccountOut], dependencies=[Depends(require_role(Role.viewer))])
def admins(db: Session = Depends(get_db)) -> list[AdminAccountOut]:
    rows = list(db.execute(select(TwinAdminAccount).order_by(TwinAdminAccount.sam)).scalars().all())
    return [AdminAccountOut.model_validate(r) for r in rows]


@router.get("/graph", dependencies=[Depends(require_role(Role.viewer))])
def graph() -> dict:
    return seed_mod.graph()


@router.get("/scenarios", response_model=list[ScenarioOut], dependencies=[Depends(require_role(Role.viewer))])
def scenarios() -> list[ScenarioOut]:
    out = []
    for s in _scenarios():
        out.append(ScenarioOut(
            scenario_id=s.scenario_id, name=s.name, description=s.description,
            attack_techniques=s.attack_techniques, entities=s.entities,
            source_types=sorted({e.source_type for e in s.events}), event_count=len(s.events),
            lab_scans=s.lab_scans,
        ))
    return out


@router.get("/scenario-runs", response_model=list[ScenarioRunOut], dependencies=[Depends(require_role(Role.viewer))])
def scenario_runs(db: Session = Depends(get_db), limit: int = Query(50, ge=1, le=200)) -> list[ScenarioRunOut]:
    rows = list(db.execute(
        select(TwinScenarioRun).order_by(TwinScenarioRun.created_at.desc()).limit(limit)
    ).scalars().all())
    return [ScenarioRunOut.model_validate(r) for r in rows]


@router.get("/scenario-runs/{run_id}", dependencies=[Depends(require_role(Role.viewer))])
def scenario_run_detail(run_id: uuid.UUID, db: Session = Depends(get_db)) -> dict:
    run = db.get(TwinScenarioRun, run_id)
    if run is None:
        raise NotFoundError("Scenario run not found")
    return {
        "run": ScenarioRunOut.model_validate(run).model_dump(mode="json"),
        "unified_incident": replay_mod.unified_incident(db, run),
    }


@router.post("/seed")
def seed(
    body: SeedRequest, db: Session = Depends(get_db),
    admin: User = Depends(require_role(Role.admin)), ip: str = Depends(client_ip),
) -> dict:
    """Seed the canonical synthetic enterprise into the database (admin)."""
    counts = seed_mod.seed_twin(db, seed=body.seed, force=body.force)
    audit_service.record(db, action="twin.seed", actor_id=admin.id, actor_label=admin.username,
                         source_ip=ip, detail=counts)
    db.commit()
    return {"seeded": True, "counts": counts}


@router.post("/scenarios/{scenario_id}/replay")
def replay_scenario(
    scenario_id: str, body: ReplayRequest, db: Session = Depends(get_db),
    admin: User = Depends(require_role(Role.admin)), ip: str = Depends(client_ip),
) -> dict:
    """Replay a prerecorded scenario deterministically (admin). mode=events|full."""
    scenario = next((s for s in _scenarios() if s.scenario_id == scenario_id), None)
    if scenario is None:
        raise NotFoundError("Scenario not found")
    summary = replay_mod.replay(db, scenario, mode=body.mode, actor_label=admin.username)
    audit_service.record(db, action="twin.replay", actor_id=admin.id, actor_label=admin.username,
                         source_ip=ip, detail={"scenario": scenario_id, "mode": body.mode,
                                              "incidents": summary["incidents"]})
    db.commit()
    return summary


@router.post("/reset")
def reset(
    db: Session = Depends(get_db), scenario_run_id: uuid.UUID | None = None,
    admin: User = Depends(require_role(Role.admin)), ip: str = Depends(client_ip),
) -> dict:
    """Remove scenario-injected events/alerts/incidents (admin). All runs, or one."""
    deleted = replay_mod.reset(db, scenario_run_id=scenario_run_id)
    audit_service.record(db, action="twin.reset", actor_id=admin.id, actor_label=admin.username,
                         source_ip=ip, detail=deleted)
    db.commit()
    return {"reset": True, "deleted": deleted}
