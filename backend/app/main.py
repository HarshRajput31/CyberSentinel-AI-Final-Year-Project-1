"""CyberSentinel AI backend application factory (SVC-API).

Phase 01 scope: platform core only (auth, RBAC, users, audit, health, monitoring).
No labs/agents are mounted yet (they arrive in later phases).
"""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import __version__
from app.api.v1.router import api_router
from app.api.v1.routes import health
from app.core.config import settings
from app.core.errors import register_exception_handlers
from app.core.logging import configure_logging, get_logger
from app.db.session import SessionLocal, check_db_connection
from app.middleware import RequestContextMiddleware
from app.services import user_service

logger = get_logger("app.main")


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_logging(settings.log_level, settings.log_json)
    logger.info("startup", extra={"environment": settings.environment, "version": __version__})
    # Best-effort bootstrap admin (only if BOOTSTRAP_ADMIN_PASSWORD is set and DB is up).
    if settings.bootstrap_admin_password and check_db_connection():
        db = SessionLocal()
        try:
            created = user_service.ensure_bootstrap_admin(
                db, settings.bootstrap_admin_username, settings.bootstrap_admin_password
            )
            db.commit()
            if created:
                logger.info("bootstrap_admin_created", extra={"username": created.username})
        except Exception:  # noqa: BLE001 - never block startup on bootstrap
            db.rollback()
            logger.exception("bootstrap_admin_failed")
        finally:
            db.close()
    # Sync detection rules from disk so the SIEM has its ruleset on boot.
    if settings.siem_sync_rules_on_startup and check_db_connection():
        from app.siem.detection.loader import sync_rules

        db = SessionLocal()
        try:
            n = sync_rules(db)
            db.commit()
            logger.info("detection_rules_synced", extra={"count": n})
        except Exception:  # noqa: BLE001 - never block startup on rule sync
            db.rollback()
            logger.exception("detection_rules_sync_failed")
        finally:
            db.close()
    yield
    logger.info("shutdown")


def create_app() -> FastAPI:
    configure_logging(settings.log_level, settings.log_json)
    app = FastAPI(
        title=settings.app_name,
        version=__version__,
        docs_url="/docs" if not settings.is_production else None,
        redoc_url=None,
        openapi_url=f"{settings.api_v1_prefix}/openapi.json",
        lifespan=lifespan,
    )

    app.add_middleware(RequestContextMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    register_exception_handlers(app)

    # Public health endpoints at root; versioned API under /api/v1.
    app.include_router(health.router)
    app.include_router(api_router, prefix=settings.api_v1_prefix)

    return app


app = create_app()
