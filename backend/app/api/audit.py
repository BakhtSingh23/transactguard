from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import Cursor, encode_cursor, pagination, require_permission
from app.core.db import get_session
from app.models.audit import AuditLog
from app.models.user import User
from app.schemas.audit import AuditLogListResponse, AuditLogResponse, AuditVerifyResponse
from app.services.audit import AuditService

router = APIRouter(prefix="/audit-logs", tags=["audit"])


def _row(row: AuditLog) -> dict:
    return {
        "id": row.id,
        "seq": row.seq,
        "actor_id": row.actor_id,
        "action": row.action,
        "resource_type": row.resource_type,
        "resource_id": row.resource_id,
        "ip": row.ip,
        "request_id": row.request_id,
        "metadata": row.metadata_ or {},
        "prev_hash": row.prev_hash,
        "hash": row.hash,
        "created_at": row.created_at,
    }


@router.get("", response_model=AuditLogListResponse, summary="Read the audit log")
async def list_audit_logs(
    action: str | None = Query(default=None, max_length=64),
    actor_id: uuid.UUID | None = Query(default=None),
    created_from: datetime | None = Query(default=None),
    created_to: datetime | None = Query(default=None),
    page: tuple[int, Cursor | None] = Depends(pagination),
    _actor: User = Depends(require_permission("audit:read")),
    session: AsyncSession = Depends(get_session),
) -> AuditLogListResponse:
    limit, cursor = page
    stmt = select(AuditLog)
    if action:
        stmt = stmt.where(AuditLog.action == action)
    if actor_id:
        stmt = stmt.where(AuditLog.actor_id == actor_id)
    if created_from:
        stmt = stmt.where(AuditLog.created_at >= created_from)
    if created_to:
        stmt = stmt.where(AuditLog.created_at <= created_to)
    if cursor is not None:
        stmt = stmt.where(
            or_(
                AuditLog.created_at < cursor.created_at,
                and_(AuditLog.created_at == cursor.created_at, AuditLog.id < cursor.id),
            )
        )
    stmt = stmt.order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).limit(limit + 1)
    rows = (await session.execute(stmt)).scalars().all()
    has_more = len(rows) > limit
    rows = rows[:limit]
    return AuditLogListResponse(
        data=[AuditLogResponse.model_validate(_row(row)) for row in rows],
        next_cursor=encode_cursor(rows[-1].created_at, rows[-1].id) if has_more and rows else None,
        has_more=has_more,
    )


@router.get("/verify", response_model=AuditVerifyResponse, summary="Verify the hash chain")
async def verify_audit_log(
    _actor: User = Depends(require_permission("audit:read")),
    session: AsyncSession = Depends(get_session),
) -> AuditVerifyResponse:
    result = await AuditService(session).verify()
    return AuditVerifyResponse(
        ok=result.ok,
        checked=result.checked,
        head_seq=result.head_seq,
        first_broken_seq=result.first_broken_seq,
        first_broken_id=result.first_broken_id,
        reason=result.reason,
    )
