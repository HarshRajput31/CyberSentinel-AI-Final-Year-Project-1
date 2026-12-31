"""Aggregate all /api/v1 routers."""

from __future__ import annotations

from fastapi import APIRouter

from app.api.v1.routes import (
    agents,
    alerts,
    audit,
    auth,
    events,
    identity,
    incidents,
    live,
    malware,
    phishing,
    reports,
    rules,
    siem,
    soc,
    system,
    twin,
    users,
    websec,
)

api_router = APIRouter()
api_router.include_router(auth.router)
api_router.include_router(users.router)
api_router.include_router(system.router)
api_router.include_router(audit.router)
# SVC-SIEM (Phase 03)
api_router.include_router(events.router)
api_router.include_router(rules.router)
api_router.include_router(alerts.router)
api_router.include_router(incidents.router)
api_router.include_router(siem.router)
# SVC-WEBSEC (L2 / Phase 04)
api_router.include_router(websec.router)
# SVC-IDENTITY (L1 / Phase 05)
api_router.include_router(identity.router)
# SVC-PHISH (L4 / Phase 06)
api_router.include_router(phishing.router)
# SVC-MALWARE (L5 / Phase 07)
api_router.include_router(malware.router)
# SVC-TWIN (Enterprise Digital Twin / Phase 08)
api_router.include_router(twin.router)
# A4 SOC agent + SVC-LLM (Phase 09)
api_router.include_router(soc.router)
# AI agents A1–A6 (Phase 09B)
api_router.include_router(agents.router)
# Reporting & validation (Phase 10)
api_router.include_router(reports.router)
# Live telemetry ingestion + monitoring mode (live-data integration)
api_router.include_router(live.router)
