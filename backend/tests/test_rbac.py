"""TC-003 — role-based access control (FR-003)."""

from __future__ import annotations

from app.db.models.user import Role


def _auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def test_viewer_cannot_list_users(client, token_factory):
    token = token_factory("viewer1", "password-123456", Role.viewer)
    res = client.get("/api/v1/users", headers=_auth(token))
    assert res.status_code == 403
    assert res.headers["content-type"].startswith("application/problem+json")


def test_analyst_can_list_but_not_create_users(client, token_factory):
    token = token_factory("analyst1", "password-123456", Role.analyst)
    assert client.get("/api/v1/users", headers=_auth(token)).status_code == 200
    res = client.post(
        "/api/v1/users",
        headers=_auth(token),
        json={"username": "newbie", "password": "password-123456", "role": "viewer"},
    )
    assert res.status_code == 403


def test_admin_can_create_user(client, token_factory):
    token = token_factory("admin1", "password-123456", Role.admin)
    res = client.post(
        "/api/v1/users",
        headers=_auth(token),
        json={"username": "created", "password": "password-123456", "role": "analyst"},
    )
    assert res.status_code == 201, res.text
    assert res.json()["role"] == "analyst"


def test_viewer_can_read_platform_status(client, token_factory):
    token = token_factory("viewer2", "password-123456", Role.viewer)
    res = client.get("/api/v1/platform/status", headers=_auth(token))
    assert res.status_code == 200
    assert "resources" in res.json()


def test_audit_requires_admin(client, token_factory):
    token = token_factory("analyst2", "password-123456", Role.analyst)
    assert client.get("/api/v1/audit", headers=_auth(token)).status_code == 403
