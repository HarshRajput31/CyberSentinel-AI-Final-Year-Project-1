"""Pytest fixtures. Runs against a PostgreSQL *test* database.

Safety: refuses to run unless the configured database name looks like a test DB
(ends with `_test`) or ENVIRONMENT=test, so a real DB is never truncated.
"""

from __future__ import annotations

import os

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

# Ensure a test-shaped config before importing the app/settings.
os.environ.setdefault("ENVIRONMENT", "test")
os.environ.setdefault("SECRET_KEY", "test-secret-key-not-for-production")
os.environ.setdefault("POSTGRES_DB", "cybersentinel_test")
os.environ.setdefault("POSTGRES_HOST", os.environ.get("POSTGRES_HOST", "127.0.0.1"))
os.environ.setdefault("LOGIN_RATE_LIMIT_PER_MINUTE", "1000")

from app.core.config import settings  # noqa: E402
from app.db import models  # noqa: E402,F401  (register tables)
from app.db.base import Base  # noqa: E402
from app.db.models.user import Role  # noqa: E402
from app.db.session import SessionLocal, engine  # noqa: E402
from app.main import create_app  # noqa: E402
from app.schemas.user import UserCreate  # noqa: E402
from app.services import auth_service, user_service  # noqa: E402


def _is_test_db() -> bool:
    return settings.environment == "test" or settings.postgres_db.endswith("_test")


def _build_schema_via_migrations() -> None:
    """Apply real Alembic migrations to the test DB (faithful schema incl. generated
    columns, GIN index and the incident sequence)."""
    from pathlib import Path

    from alembic import command
    from alembic.config import Config

    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))

    cfg = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    cfg.set_main_option("script_location", str(Path(__file__).resolve().parents[1] / "migrations"))
    command.upgrade(cfg, "head")


@pytest.fixture(scope="session", autouse=True)
def _schema():
    if not _is_test_db():
        pytest.exit(f"Refusing to run tests against non-test DB '{settings.postgres_db}'.")
    _build_schema_via_migrations()
    yield


# All domain tables (truncated between tests). alembic_version is left alone.
_TABLES = [t.name for t in Base.metadata.sorted_tables]


@pytest.fixture(autouse=True)
def _clean_tables(_schema):
    # Truncate between tests for isolation; reset the in-process login limiter.
    with engine.begin() as conn:
        conn.execute(text(f"TRUNCATE {', '.join(_TABLES)} RESTART IDENTITY CASCADE"))
    auth_service._login_limiter._hits.clear()  # type: ignore[attr-defined]
    yield


@pytest.fixture
def db():
    session = SessionLocal()
    try:
        yield session
        session.commit()
    finally:
        session.close()


@pytest.fixture
def client():
    app = create_app()
    with TestClient(app) as c:
        yield c


@pytest.fixture
def make_user(db):
    def _make(username: str, password: str, role: Role) -> None:
        user_service.create_user(db, UserCreate(username=username, password=password, role=role))
        db.commit()

    return _make


@pytest.fixture
def token_factory(client, make_user):
    def _token(username: str, password: str, role: Role) -> str:
        make_user(username, password, role)
        res = client.post("/api/v1/auth/login", json={"username": username, "password": password})
        assert res.status_code == 200, res.text
        return res.json()["access_token"]

    return _token
