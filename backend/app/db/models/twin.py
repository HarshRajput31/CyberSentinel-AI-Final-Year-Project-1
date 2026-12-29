"""Enterprise Digital Twin models (SVC-TWIN, Phase 08).

Persist the canonical synthetic enterprise (employees, assets, admin accounts,
security policies) and the record of scenario replays (with the exact events/alerts/
incidents each produced, so a reset can remove precisely that data).
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, new_uuid


class TwinEmployee(Base):
    __tablename__ = "twin_employees"

    id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), primary_key=True, default=new_uuid)
    emp_id: Mapped[str] = mapped_column(String(32), nullable=False, unique=True, index=True)
    first_name: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    last_name: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    username: Mapped[str] = mapped_column(String(96), nullable=False, index=True)
    upn: Mapped[str] = mapped_column(String(160), nullable=False, default="")
    email: Mapped[str] = mapped_column(String(160), nullable=False, default="", index=True)
    department: Mapped[str] = mapped_column(String(64), nullable=False, default="", index=True)
    title: Mapped[str] = mapped_column(String(96), nullable=False, default="")
    workstation: Mapped[str] = mapped_column(String(32), nullable=False, default="", index=True)
    manager_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    is_privileged: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)


class TwinAsset(Base):
    __tablename__ = "twin_assets"

    id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), primary_key=True, default=new_uuid)
    asset_id: Mapped[str] = mapped_column(String(32), nullable=False, unique=True, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    asset_type: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    classification: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    segment: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    ip: Mapped[str | None] = mapped_column(String(45), nullable=True)
    os_or_service: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    owner_emp_id: Mapped[str | None] = mapped_column(String(32), nullable=True, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")


class TwinAdminAccount(Base):
    __tablename__ = "twin_admin_accounts"

    id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), primary_key=True, default=new_uuid)
    sam: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    upn: Mapped[str] = mapped_column(String(160), nullable=False, default="")
    scope: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    owner_emp_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")


class TwinPolicy(Base):
    __tablename__ = "twin_policies"

    id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), primary_key=True, default=new_uuid)
    policy_id: Mapped[str] = mapped_column(String(32), nullable=False, unique=True, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    category: Mapped[str] = mapped_column(String(32), nullable=False, default="", index=True)
    statement: Mapped[str] = mapped_column(Text, nullable=False, default="")


class TwinScenarioRun(Base):
    __tablename__ = "twin_scenario_runs"

    id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), primary_key=True, default=new_uuid)
    scenario_id: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    scenario_name: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    mode: Mapped[str] = mapped_column(String(16), nullable=False, default="events")
    event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    alert_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    incident_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    event_ids: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    alert_ids: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    incident_ids: Mapped[list] = mapped_column(JSONB, nullable=False, default=list)
    primary_incident_id: Mapped[uuid.UUID | None] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True
    )
    details: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
