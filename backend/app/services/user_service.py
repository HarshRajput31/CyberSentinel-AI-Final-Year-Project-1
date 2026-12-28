"""User management service (FR-002/003)."""

from __future__ import annotations

import uuid

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.errors import ConflictError, NotFoundError
from app.core.security import hash_password
from app.db.models.user import Role, User
from app.schemas.user import UserCreate, UserUpdate


def get_by_username(db: Session, username: str) -> User | None:
    return db.scalar(select(User).where(User.username == username))


def get_by_id(db: Session, user_id: uuid.UUID) -> User | None:
    return db.get(User, user_id)


def require(db: Session, user_id: uuid.UUID) -> User:
    user = get_by_id(db, user_id)
    if user is None:
        raise NotFoundError("User not found")
    return user


def list_users(db: Session, limit: int = 50, offset: int = 0) -> tuple[list[User], int]:
    stmt = select(User).order_by(User.created_at.asc()).limit(limit).offset(offset)
    items = list(db.scalars(stmt).all())
    total = db.scalar(select(func.count()).select_from(User)) or 0
    return items, total


def create_user(db: Session, data: UserCreate) -> User:
    if get_by_username(db, data.username) is not None:
        raise ConflictError("Username already exists")
    user = User(
        username=data.username,
        email=data.email,
        role=data.role,
        password_hash=hash_password(data.password),
        is_active=True,
    )
    db.add(user)
    try:
        db.flush()
    except IntegrityError as exc:  # unique email, race, etc.
        db.rollback()
        raise ConflictError("User conflicts with an existing record") from exc
    return user


def update_user(db: Session, user: User, data: UserUpdate) -> User:
    if data.email is not None:
        user.email = data.email
    if data.role is not None:
        user.role = data.role
    if data.is_active is not None:
        user.is_active = data.is_active
    if data.password is not None:
        user.password_hash = hash_password(data.password)
    db.flush()
    return user


def ensure_bootstrap_admin(db: Session, username: str, password: str) -> User | None:
    """Create the first admin if it does not exist. Returns the created user or None."""
    if not password:
        return None
    if get_by_username(db, username) is not None:
        return None
    user = User(
        username=username,
        role=Role.admin,
        password_hash=hash_password(password),
        is_active=True,
    )
    db.add(user)
    db.flush()
    return user
