"""User, role and permission models (FR-002, FR-003).

RBAC model:
- Role is a coarse tier: admin > analyst > viewer (ordered privilege).
- Permission is a fine-grained capability string (e.g. "users:write").
- A user has exactly one Role, plus optional extra Permissions granted on top.
"""

from __future__ import annotations

import enum
import uuid
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, Enum, ForeignKey, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import UUID as PgUUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin, new_uuid

if TYPE_CHECKING:
    pass


class Role(str, enum.Enum):
    admin = "admin"
    analyst = "analyst"
    viewer = "viewer"

    @property
    def level(self) -> int:
        return {"viewer": 1, "analyst": 2, "admin": 3}[self.value]


class Permission(str, enum.Enum):
    users_read = "users:read"
    users_write = "users:write"
    audit_read = "audit:read"
    system_read = "system:read"
    # Lab/agent permissions are reserved for later phases (not used in Phase 01).


# Default fine-grained permissions implied by each role tier.
ROLE_DEFAULT_PERMISSIONS: dict[Role, set[Permission]] = {
    Role.viewer: {Permission.system_read},
    Role.analyst: {Permission.system_read, Permission.users_read},
    Role.admin: set(Permission),
}


class User(Base, TimestampMixin):
    __tablename__ = "users"

    id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), primary_key=True, default=new_uuid)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    email: Mapped[str | None] = mapped_column(String(255), unique=True, nullable=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[Role] = mapped_column(Enum(Role, name="role"), nullable=False, default=Role.viewer)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)

    extra_permissions: Mapped[list[UserPermission]] = relationship(
        back_populates="user", cascade="all, delete-orphan", lazy="selectin"
    )

    def effective_permissions(self) -> set[Permission]:
        perms = set(ROLE_DEFAULT_PERMISSIONS.get(self.role, set()))
        perms |= {p.permission for p in self.extra_permissions}
        return perms

    def has_permission(self, permission: Permission) -> bool:
        return permission in self.effective_permissions()


class UserPermission(Base):
    __tablename__ = "user_permissions"
    __table_args__ = (UniqueConstraint("user_id", "permission", name="uq_user_permission"),)

    id: Mapped[uuid.UUID] = mapped_column(PgUUID(as_uuid=True), primary_key=True, default=new_uuid)
    user_id: Mapped[uuid.UUID] = mapped_column(
        PgUUID(as_uuid=True), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    permission: Mapped[Permission] = mapped_column(Enum(Permission, name="permission"), nullable=False)

    user: Mapped[User] = relationship(back_populates="extra_permissions")
