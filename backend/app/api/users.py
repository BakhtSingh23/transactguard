from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import (
    Cursor,
    encode_cursor,
    get_current_user,
    pagination,
    request_meta,
    require_permission,
)
from app.core.db import get_session
from app.core.errors import AppError, ForbiddenError, NotFoundError
from app.core.permissions import (
    ROLE_MERCHANT_OWNER,
    can_assign_role,
    is_platform_role,
)
from app.core.security import hash_password
from app.models.user import User
from app.schemas.users import UserCreate, UserListResponse, UserResponse, UserUpdate
from app.services.audit import AuditService
from app.services.payments import RequestMeta

router = APIRouter(prefix="/users", tags=["users"])


def _visible_merchant_filter(actor: User, requested: uuid.UUID | None) -> uuid.UUID | None:
    if actor.role == "admin":
        return requested
    # A merchant owner only ever sees their own merchant, whatever they ask for.
    return actor.merchant_id


@router.get("", response_model=UserListResponse, summary="List users")
async def list_users(
    merchant_id: uuid.UUID | None = Query(default=None),
    page: tuple[int, Cursor | None] = Depends(pagination),
    actor: User = Depends(require_permission("users:read")),
    session: AsyncSession = Depends(get_session),
) -> UserListResponse:
    limit, cursor = page
    scope = _visible_merchant_filter(actor, merchant_id)
    stmt = select(User)
    if scope is not None:
        stmt = stmt.where(User.merchant_id == scope)
    if cursor is not None:
        stmt = stmt.where(
            or_(
                User.created_at < cursor.created_at,
                and_(User.created_at == cursor.created_at, User.id < cursor.id),
            )
        )
    stmt = stmt.order_by(User.created_at.desc(), User.id.desc()).limit(limit + 1)
    rows = (await session.execute(stmt)).scalars().all()
    has_more = len(rows) > limit
    rows = rows[:limit]
    return UserListResponse(
        data=[UserResponse.model_validate(row) for row in rows],
        next_cursor=encode_cursor(rows[-1].created_at, rows[-1].id) if has_more and rows else None,
        has_more=has_more,
    )


@router.post("", response_model=UserResponse, status_code=201, summary="Create a user")
async def create_user(
    payload: UserCreate,
    request: Request,
    actor: User = Depends(require_permission("users:write")),
    session: AsyncSession = Depends(get_session),
) -> UserResponse:
    meta = request_meta(request)
    if not can_assign_role(actor.role, payload.role):
        raise ForbiddenError("You cannot assign that role.")

    if is_platform_role(payload.role):
        if payload.merchant_id is not None:
            raise AppError(
                "invalid_merchant_scope",
                "Platform roles must not belong to a merchant.",
                422,
            )
        merchant_id = None
    else:
        merchant_id = payload.merchant_id or actor.merchant_id
        if merchant_id is None:
            raise AppError("merchant_required", "Merchant-scoped roles need a merchant.", 422)
        if actor.role != "admin" and merchant_id != actor.merchant_id:
            raise NotFoundError("Merchant not found.")

    existing = (
        await session.execute(select(User).where(User.email == payload.email))
    ).scalar_one_or_none()
    if existing is not None:
        raise AppError("email_taken", "An account with this email already exists.", 409)

    user = User(
        email=payload.email,
        password_hash=hash_password(payload.password),
        role=payload.role,
        merchant_id=merchant_id,
        is_active=True,
    )
    session.add(user)
    await session.flush()
    await AuditService(session).append(
        action="user.created",
        resource_type="user",
        resource_id=user.id,
        actor_id=actor.id,
        ip=meta.ip,
        request_id=meta.request_id,
        metadata={"role": user.role, "merchant_id": str(merchant_id) if merchant_id else None},
    )
    await session.commit()
    return UserResponse.model_validate(user)


async def _active_owner_count(session: AsyncSession, merchant_id: uuid.UUID) -> int:
    return int(
        (
            await session.execute(
                select(func.count())
                .select_from(User)
                .where(
                    User.merchant_id == merchant_id,
                    User.role == ROLE_MERCHANT_OWNER,
                    User.is_active.is_(True),
                )
            )
        ).scalar_one()
    )


@router.patch("/{user_id}", response_model=UserResponse, summary="Change a user")
async def update_user(
    user_id: uuid.UUID,
    payload: UserUpdate,
    request: Request,
    actor: User = Depends(require_permission("users:write")),
    session: AsyncSession = Depends(get_session),
) -> UserResponse:
    meta = request_meta(request)
    target = await session.get(User, user_id)
    if target is None:
        raise NotFoundError("User not found.")
    # Another merchant's user is a 404, never a 403.
    if actor.role != "admin" and target.merchant_id != actor.merchant_id:
        raise NotFoundError("User not found.")
    if target.id == actor.id and payload.is_active is False:
        raise AppError("self_lockout", "You cannot deactivate your own account.", 422)

    if payload.role is not None and payload.role != target.role:
        if not can_assign_role(actor.role, payload.role):
            raise ForbiddenError("You cannot assign that role.")
        if is_platform_role(payload.role) != is_platform_role(target.role):
            raise AppError(
                "invalid_role_change",
                "A user cannot move between platform and merchant scope.",
                422,
            )
        if (
            target.role == ROLE_MERCHANT_OWNER
            and target.merchant_id is not None
            and await _active_owner_count(session, target.merchant_id) <= 1
        ):
            raise AppError(
                "last_owner",
                "A merchant must keep at least one active owner.",
                422,
            )
        previous_role = target.role
        target.role = payload.role
        await AuditService(session).append(
            action="user.role_changed",
            resource_type="user",
            resource_id=target.id,
            actor_id=actor.id,
            ip=meta.ip,
            request_id=meta.request_id,
            metadata={"from": previous_role, "to": payload.role},
        )

    if payload.is_active is not None and payload.is_active != target.is_active:
        if (
            payload.is_active is False
            and target.role == ROLE_MERCHANT_OWNER
            and target.merchant_id is not None
            and await _active_owner_count(session, target.merchant_id) <= 1
        ):
            raise AppError(
                "last_owner",
                "A merchant must keep at least one active owner.",
                422,
            )
        target.is_active = payload.is_active
        await AuditService(session).append(
            action="user.activated" if payload.is_active else "user.deactivated",
            resource_type="user",
            resource_id=target.id,
            actor_id=actor.id,
            ip=meta.ip,
            request_id=meta.request_id,
            metadata={},
        )

    await session.flush()
    await session.commit()
    return UserResponse.model_validate(target)
