"""Live telemetry ingestion + monitoring-mode routes.

LIVE data is genuine host telemetry pushed by read-only collectors and stored with
`data_classification='live'`; it is detected/correlated through the normal SIEM pipeline.
Collectors authenticate as admin. The mode selector (live/demo/hybrid) governs how
dashboards filter by provenance. The platform never silently serves demo data as live.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.deps import client_ip, require_role
from app.core.errors import AppError
from app.db.models.user import Role, User
from app.db.session import get_db
from app.live import service as live
from app.schemas.live import LiveIngestRequest, ModeUpdate
from app.services import audit_service

router = APIRouter(prefix="/live", tags=["live"])


class _BadRequest(AppError):
    status_code = 400
    title = "Bad request"


@router.get("/mode", dependencies=[Depends(require_role(Role.viewer))])
def get_mode(db: Session = Depends(get_db)) -> dict:
    return {"mode": live.get_mode(db), "modes": list(live.MODES)}


@router.put("/mode", dependencies=[Depends(require_role(Role.admin))])
def set_mode(body: ModeUpdate, db: Session = Depends(get_db),
            admin: User = Depends(require_role(Role.admin)), ip: str = Depends(client_ip)) -> dict:
    mode = live.set_mode(db, body.mode)
    audit_service.record(db, action="live.set_mode", actor_id=admin.id, actor_label=admin.username,
                         source_ip=ip, detail={"mode": mode})
    db.commit()
    return {"mode": mode}


@router.get("/status", dependencies=[Depends(require_role(Role.viewer))])
def status(db: Session = Depends(get_db)) -> dict:
    return live.live_source_status(db)


@router.post("/ingest")
def ingest(body: LiveIngestRequest, db: Session = Depends(get_db),
           admin: User = Depends(require_role(Role.admin)), ip: str = Depends(client_ip)) -> dict:
    """Ingest a batch of genuine live telemetry from a read-only collector (admin)."""
    if not body.records:
        return {"source_type": body.source_type, "parsed": 0, "inserted": 0, "duplicates": 0,
                "errors": 0, "alerts_created": 0}
    try:
        result = live.ingest_live(db, source_type=body.source_type, records=body.records,
                                  collector=body.collector)
    except ValueError as exc:
        raise _BadRequest(str(exc)) from exc
    audit_service.record(db, action="live.ingest", actor_id=admin.id, actor_label=admin.username,
                         source_ip=ip, detail={"source_type": body.source_type, "collector": body.collector,
                                              "inserted": result["inserted"]})
    db.commit()
    return result
