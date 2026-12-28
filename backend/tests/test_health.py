"""TC-006 — health & readiness endpoints (FR-006)."""

from __future__ import annotations


def test_healthz_ok(client):
    res = client.get("/healthz")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert "version" in body


def test_readyz_reports_database(client):
    res = client.get("/readyz")
    # DB is up in the test environment, so readiness is 200 and db component ready.
    assert res.status_code == 200
    body = res.json()
    assert body["ready"] is True
    names = {c["name"] for c in body["components"]}
    assert "database" in names


def test_openapi_published(client):
    res = client.get("/api/v1/openapi.json")
    assert res.status_code == 200
    assert res.json()["info"]["title"]
