"""User & permission management routes (FR-002/003). Admin-guarded."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.api.deps import client_ip, require_role
from app.db.models.user import Permission, Role, User, UserPermission
from app.db.session import get_db
from app.schemas.user import UserCreate, UserListOut, UserOut, UserUpdate
from app.services import audit_service, user_service

router = APIRouter(prefix="/users", tags=["users"])


def _to_out(user: User) -> UserOut:
    return UserOut(
        id=user.id, username=user.username, email=user.email, role=user.role,
        is_active=user.is_active,
        permissions=sorted(user.effective_permissions(), key=lambda p: p.value),
    )


@router.get("", response_model=UserListOut, dependencies=[Depends(require_role(Role.analyst))])
def list_users(
    db: Session = Depends(get_db),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
) -> UserListOut:
    items, total = user_service.list_users(db, limit=limit, offset=offset)
    return UserListOut(items=[_to_out(u) for u in items], total=total)


@router.post("", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    body: UserCreate,
    db: Session = Depends(get_db),
    admin: User = Depends(require_role(Role.admin)),
    ip: str = Depends(client_ip),
) -> UserOut:
    user = user_service.create_user(db, body)
    audit_service.record(
        db, action="user.create", actor_id=admin.id, actor_label=admin.username,
        target=user.username, source_ip=ip, detail={"role": user.role.value},
    )
    return _to_out(user)


@router.get("/{user_id}", response_model=UserOut, dependencies=[Depends(require_role(Role.analyst))])
def get_user(user_id: uuid.UUID, db: Session = Depends(get_db)) -> UserOut:
    return _to_out(user_service.require(db, user_id))


@router.patch("/{user_id}", response_model=UserOut)
def update_user(
    user_id: uuid.UUID,
    body: UserUpdate,
    db: Session = Depends(get_db),
    admin: User = Depends(require_role(Role.admin)),
    ip: str = Depends(client_ip),
) -> UserOut:
    user = user_service.require(db, user_id)
    user = user_service.update_user(db, user, body)
    audit_service.record(
        db, action="user.update", actor_id=admin.id, actor_label=admin.username,
        target=user.username, source_ip=ip,
        detail=body.model_dump(exclude_none=True, exclude={"password"}),
    )
    return _to_out(user)


@router.post("/{user_id}/permissions/{permission}", response_model=UserOut)
def grant_permission(
    user_id: uuid.UUID,
    permission: Permission,
    db: Session = Depends(get_db),
    admin: User = Depends(require_role(Role.admin)),
    ip: str = Depends(client_ip),
) -> UserOut:
    user = user_service.require(db, user_id)
    if permission not in {p.permission for p in user.extra_permissions}:
        user.extra_permissions.append(UserPermission(user_id=user.id, permission=permission))
        db.flush()
    audit_service.record(
        db, action="user.grant_permission", actor_id=admin.id, actor_label=admin.username,
        target=user.username, source_ip=ip, detail={"permission": permission.value},
    )
    return _to_out(user)


@router.delete("/{user_id}/permissions/{permission}", response_model=UserOut)
def revoke_permission(
    user_id: uuid.UUID,
    permission: Permission,
    db: Session = Depends(get_db),
    admin: User = Depends(require_role(Role.admin)),
    ip: str = Depends(client_ip),
) -> UserOut:
    user = user_service.require(db, user_id)
    for up in list(user.extra_permissions):
        if up.permission == permission:
            user.extra_permissions.remove(up)
    db.flush()
    audit_service.record(
        db, action="user.revoke_permission", actor_id=admin.id, actor_label=admin.username,
        target=user.username, source_ip=ip, detail={"permission": permission.value},
    )
    return _to_out(user)
