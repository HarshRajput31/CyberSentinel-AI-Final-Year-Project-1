"""User schemas."""

from __future__ import annotations

import uuid

from pydantic import BaseModel, ConfigDict, Field

from app.db.models.user import Permission, Role

# Pragmatic email pattern (avoids pulling in email-validator); good enough for local accounts.
_EMAIL_RE = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"


class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9._-]+$")
    password: str = Field(min_length=12, max_length=256)
    email: str | None = Field(default=None, max_length=255, pattern=_EMAIL_RE)
    role: Role = Role.viewer


class UserUpdate(BaseModel):
    email: str | None = Field(default=None, max_length=255, pattern=_EMAIL_RE)
    role: Role | None = None
    is_active: bool | None = None
    password: str | None = Field(default=None, min_length=12, max_length=256)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    username: str
    email: str | None
    role: Role
    is_active: bool
    permissions: list[Permission] = []


class UserListOut(BaseModel):
    items: list[UserOut]
    total: int
