"""Shared API dependencies: DB session, current user, RBAC guards (FR-002/003)."""

from __future__ import annotations

import uuid
from collections.abc import Callable

import jwt
from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.errors import AuthenticationError, AuthorizationError
from app.core.security import decode_token
from app.db.models.user import Permission, Role, User
from app.db.session import get_db
from app.services import user_service

# auto_error=False so we can raise our own problem+json 401 instead of FastAPI's default.
_bearer = HTTPBearer(auto_error=False)


def get_current_user(
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> User:
    if creds is None or not creds.credentials:
        raise AuthenticationError("Missing bearer token")
    try:
        payload = decode_token(creds.credentials, expected_type="access")
    except jwt.ExpiredSignatureError as exc:
        raise AuthenticationError("Token expired") from exc
    except jwt.InvalidTokenError as exc:
        raise AuthenticationError("Invalid token") from exc

    sub = payload.get("sub")
    try:
        user_id = uuid.UUID(str(sub))
    except (ValueError, TypeError) as exc:
        raise AuthenticationError("Invalid token subject") from exc

    user = user_service.get_by_id(db, user_id)
    if user is None or not user.is_active:
        raise AuthenticationError("User not found or inactive")
    return user


def require_role(minimum: Role) -> Callable[..., User]:
    """Dependency factory enforcing a minimum role tier (admin > analyst > viewer)."""

    def _guard(user: User = Depends(get_current_user)) -> User:
        if user.role.level < minimum.level:
            raise AuthorizationError(f"Requires role '{minimum.value}' or higher")
        return user

    return _guard


def require_permission(permission: Permission) -> Callable[..., User]:
    """Dependency factory enforcing a fine-grained permission."""

    def _guard(user: User = Depends(get_current_user)) -> User:
        if not user.has_permission(permission):
            raise AuthorizationError(f"Missing permission '{permission.value}'")
        return user

    return _guard


def client_ip(request: Request) -> str:
    # Single-node, localhost-bound MVP: trust the direct peer. (No proxy headers.)
    return request.client.host if request.client else "unknown"
