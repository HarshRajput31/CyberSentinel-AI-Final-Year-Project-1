"""TC-002/003/007 — user & permission management + audit trail."""

from __future__ import annotations

from app.db.models.user import Role


def _auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def test_create_duplicate_user_conflicts(client, token_factory):
    token = token_factory("admin3", "password-123456", Role.admin)
    payload = {"username": "dup", "password": "password-123456", "role": "viewer"}
    assert client.post("/api/v1/users", headers=_auth(token), json=payload).status_code == 201
    res = client.post("/api/v1/users", headers=_auth(token), json=payload)
    assert res.status_code == 409


def test_weak_password_rejected(client, token_factory):
    token = token_factory("admin4", "password-123456", Role.admin)
    res = client.post(
        "/api/v1/users",
        headers=_auth(token),
        json={"username": "weak", "password": "short", "role": "viewer"},
    )
    assert res.status_code == 422


def test_grant_and_revoke_permission(client, token_factory):
    admin = token_factory("admin5", "password-123456", Role.admin)
    created = client.post(
        "/api/v1/users",
        headers=_auth(admin),
        json={"username": "perms", "password": "password-123456", "role": "viewer"},
    ).json()
    uid = created["id"]

    granted = client.post(f"/api/v1/users/{uid}/permissions/users:write", headers=_auth(admin))
    assert granted.status_code == 200
    assert "users:write" in granted.json()["permissions"]

    revoked = client.delete(f"/api/v1/users/{uid}/permissions/users:write", headers=_auth(admin))
    assert revoked.status_code == 200
    assert "users:write" not in revoked.json()["permissions"]


def test_actions_are_audited(client, token_factory):
    admin = token_factory("admin6", "password-123456", Role.admin)
    client.post(
        "/api/v1/users",
        headers=_auth(admin),
        json={"username": "audited", "password": "password-123456", "role": "viewer"},
    )
    res = client.get("/api/v1/audit", headers=_auth(admin))
    assert res.status_code == 200
    actions = {row["action"] for row in res.json()["items"]}
    assert "auth.login" in actions
    assert "user.create" in actions
