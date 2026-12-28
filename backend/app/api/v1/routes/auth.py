"""Auth routes: login, refresh, logout, me (FR-002)."""

from __future__ import annotations

import jwt
from fastapi import APIRouter, Depends, Response
from sqlalchemy.orm import Session

from app.api.deps import client_ip, get_current_user
from app.core.config import settings
from app.core.errors import AuthenticationError
from app.core.security import create_access_token, decode_token
from app.db.models.user import User
from app.db.session import get_db
from app.schemas.auth import LoginRequest, RefreshRequest, TokenResponse
from app.schemas.user import UserOut
from app.services import audit_service, auth_service, user_service

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest, db: Session = Depends(get_db), ip: str = Depends(client_ip)) -> TokenResponse:
    try:
        user, access, refresh = auth_service.authenticate(
            db, body.username, body.password, rate_key=ip
        )
    except AuthenticationError:
        audit_service.record(
            db, action="auth.login", outcome="failure", actor_label=body.username,
            source_ip=ip, detail={"reason": "invalid_credentials"},
        )
        raise
    audit_service.record(
        db, action="auth.login", outcome="success", actor_id=user.id,
        actor_label=user.username, source_ip=ip,
    )
    return TokenResponse(
        access_token=access,
        refresh_token=refresh,
        role=user.role.value,
        expires_in=settings.access_token_ttl_minutes * 60,
    )


@router.post("/refresh", response_model=TokenResponse)
def refresh(body: RefreshRequest, db: Session = Depends(get_db)) -> TokenResponse:
    try:
        payload = decode_token(body.refresh_token, expected_type="refresh")
    except jwt.InvalidTokenError as exc:
        raise AuthenticationError("Invalid refresh token") from exc
    user = user_service.get_by_id(db, _uuid(payload.get("sub")))
    if user is None or not user.is_active:
        raise AuthenticationError("User not found or inactive")
    access = create_access_token(subject=str(user.id), role=user.role.value)
    return TokenResponse(
        access_token=access,
        refresh_token=body.refresh_token,
        role=user.role.value,
        expires_in=settings.access_token_ttl_minutes * 60,
    )


@router.post("/logout", status_code=204, response_class=Response)
def logout(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
    ip: str = Depends(client_ip),
) -> Response:
    # Stateless JWT: logout is a client-side token discard. We record the intent.
    # (A server-side token denylist is a later-phase hardening item.)
    audit_service.record(
        db, action="auth.logout", actor_id=user.id, actor_label=user.username, source_ip=ip
    )
    return Response(status_code=204)


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)) -> UserOut:
    return UserOut(
        id=user.id, username=user.username, email=user.email, role=user.role,
        is_active=user.is_active, permissions=sorted(user.effective_permissions(), key=lambda p: p.value),
    )


def _uuid(value: object):
    import uuid

    try:
        return uuid.UUID(str(value))
    except (ValueError, TypeError) as exc:
        raise AuthenticationError("Invalid token subject") from exc
