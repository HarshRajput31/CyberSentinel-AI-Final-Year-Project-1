"""Idempotent seeding of the digital-twin catalog into the database."""

from __future__ import annotations

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models.twin import TwinAdminAccount, TwinAsset, TwinEmployee, TwinPolicy
from app.twin.catalog import build_enterprise
from app.twin.schema import Enterprise


def is_seeded(db: Session) -> bool:
    return (db.scalar(select(func.count()).select_from(TwinEmployee)) or 0) > 0


def seed_twin(db: Session, *, seed: int = 20261220, force: bool = False) -> dict[str, int]:
    """Build and persist the canonical enterprise. Idempotent unless force=True."""
    enterprise = build_enterprise(seed=seed)
    if force:
        for model in (TwinEmployee, TwinAsset, TwinAdminAccount, TwinPolicy):
            db.query(model).delete()
        db.flush()
    elif is_seeded(db):
        return _counts(db)

    db.add_all(TwinEmployee(
        emp_id=e.emp_id, first_name=e.first_name, last_name=e.last_name, username=e.username,
        upn=e.upn, email=e.email, department=e.department.value, title=e.title,
        workstation=e.workstation, manager_id=e.manager_id, is_privileged=e.is_privileged,
    ) for e in enterprise.employees)
    db.add_all(TwinAsset(
        asset_id=a.asset_id, name=a.name, asset_type=a.asset_type.value,
        classification=a.classification.value, segment=a.segment, ip=a.ip,
        os_or_service=a.os_or_service, owner_emp_id=a.owner_emp_id, description=a.description,
    ) for a in enterprise.assets)
    db.add_all(TwinAdminAccount(
        sam=a.sam, upn=a.upn, scope=a.scope, owner_emp_id=a.owner_emp_id, description=a.description,
    ) for a in enterprise.admins)
    db.add_all(TwinPolicy(
        policy_id=p.policy_id, name=p.name, category=p.category, statement=p.statement,
    ) for p in enterprise.policies)
    db.flush()
    return _counts(db)


def _counts(db: Session) -> dict[str, int]:
    return {
        "employees": db.scalar(select(func.count()).select_from(TwinEmployee)) or 0,
        "assets": db.scalar(select(func.count()).select_from(TwinAsset)) or 0,
        "admins": db.scalar(select(func.count()).select_from(TwinAdminAccount)) or 0,
        "policies": db.scalar(select(func.count()).select_from(TwinPolicy)) or 0,
    }


def graph(enterprise: Enterprise | None = None) -> dict[str, Any]:
    """Visualization nodes/edges: departments ↔ employees ↔ assets ↔ segments."""
    ent = enterprise or build_enterprise()
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    for dept in ent.departments:
        nodes.append({"id": f"dept:{dept}", "type": "department", "label": dept})
    # segment nodes for servers/cloud
    seen_seg: set[str] = set()
    for a in ent.assets:
        if a.segment and a.segment not in seen_seg:
            seen_seg.add(a.segment)
            nodes.append({"id": f"seg:{a.segment}", "type": "segment", "label": a.segment})
    emp_by_id = {e.emp_id: e for e in ent.employees}
    for e in ent.employees:
        nodes.append({"id": f"emp:{e.emp_id}", "type": "employee", "label": e.username,
                      "department": e.department.value, "privileged": e.is_privileged})
        edges.append({"from": f"dept:{e.department.value}", "to": f"emp:{e.emp_id}", "rel": "member"})
    for a in ent.assets:
        nodes.append({"id": f"asset:{a.asset_id}", "type": a.asset_type.value, "label": a.name,
                      "classification": a.classification.value})
        if a.owner_emp_id and a.owner_emp_id in emp_by_id:
            edges.append({"from": f"emp:{a.owner_emp_id}", "to": f"asset:{a.asset_id}", "rel": "owns"})
        if a.segment:
            edges.append({"from": f"asset:{a.asset_id}", "to": f"seg:{a.segment}", "rel": "in_segment"})
    return {"synthetic": True, "domain": ent.domain, "nodes": nodes, "edges": edges,
            "node_count": len(nodes), "edge_count": len(edges)}
