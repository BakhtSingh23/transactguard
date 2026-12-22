from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from app.schemas.common import ResponseModel


class AuditLogResponse(ResponseModel):
    id: uuid.UUID
    seq: int
    actor_id: uuid.UUID | None
    action: str
    resource_type: str
    resource_id: str | None
    ip: str | None
    request_id: str | None
    metadata: dict[str, Any] | None = None
    prev_hash: str
    hash: str
    created_at: datetime


class AuditLogListResponse(ResponseModel):
    data: list[AuditLogResponse]
    next_cursor: str | None = None
    has_more: bool = False


class AuditVerifyResponse(ResponseModel):
    ok: bool
    checked: int
    head_seq: int
    first_broken_seq: int | None = None
    first_broken_id: str | None = None
    reason: str | None = None
