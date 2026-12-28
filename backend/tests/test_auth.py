"""TC-002 — authentication (FR-002)."""

from __future__ import annotations

from app.db.models.user import Role


def test_login_success_returns_tokens(client, make_user):
    make_user("alice", "password-123456", Role.analyst)
    res = client.post("/api/v1/auth/login", json={"username": "alice", "password": "password-123456"})
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["access_token"] and body["refresh_token"]
    assert body["role"] == "analyst"
    assert body["token_type"] == "bearer"


def test_login_bad_password_401(client, make_user):
    make_user("bob", "password-123456", Role.viewer)
    res = client.post("/api/v1/auth/login", json={"username": "bob", "password": "wrong-password-1"})
    assert res.status_code == 401
    assert res.headers["content-type"].startswith("application/problem+json")


def test_login_unknown_user_401(client):
    res = client.post("/api/v1/auth/login", json={"username": "ghost", "password": "whatever-12345"})
    assert res.status_code == 401


def test_me_requires_token(client):
    assert client.get("/api/v1/auth/me").status_code == 401


def test_me_with_token(client, token_factory):
    token = token_factory("carol", "password-123456", Role.admin)
    res = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    assert res.json()["username"] == "carol"


def test_refresh_issues_new_access_token(client, make_user):
    make_user("dave", "password-123456", Role.viewer)
    login = client.post("/api/v1/auth/login", json={"username": "dave", "password": "password-123456"})
    refresh = login.json()["refresh_token"]
    res = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh})
    assert res.status_code == 200
    assert res.json()["access_token"]


def test_access_token_rejected_as_refresh(client, make_user):
    make_user("erin", "password-123456", Role.viewer)
    login = client.post("/api/v1/auth/login", json={"username": "erin", "password": "password-123456"})
    access = login.json()["access_token"]
    res = client.post("/api/v1/auth/refresh", json={"refresh_token": access})
    assert res.status_code == 401
