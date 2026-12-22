"""Idempotent write wrapper for payment endpoints."""

from __future__ import annotations

import uuid
from collections.abc import Awaitable, Callable
from typing import Any

from fastapi import Request
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.db import get_database
from app.core.flawstate import get_flaws
from app.services.idempotency import (
    IdempotencyService,
    compute_request_hash,
    validate_key,
)


def idempotency_service() -> IdempotencyService:
    return IdempotencyService(
        get_database().session_factory, get_settings().IDEMPOTENCY_TTL_SECONDS
    )


async def run_idempotent(
    *,
    request: Request,
    session: AsyncSession,
    merchant_id: uuid.UUID,
    idempotency_key: str | None,
    body: dict[str, Any],
    work: Callable[[], Awaitable[tuple[int, dict[str, Any]]]],
) -> JSONResponse:
    if get_flaws().enabled("FLAW_NO_IDEMPOTENCY"):
        # Lab flaw: the header is ignored and the work runs every time.
        status_code, payload = await work()
        await session.commit()
        return JSONResponse(status_code=status_code, content=payload)

    key = validate_key(idempotency_key)
    request_hash = compute_request_hash(request.method, request.url.path, body)
    service = idempotency_service()

    resolution = await service.begin(
        merchant_id=merchant_id, key=key, request_hash=request_hash
    )
    if resolution.replay:
        return JSONResponse(
            status_code=resolution.status or 200, content=resolution.body or {}
        )

    try:
        status_code, payload = await work()
        # The finished response is stored in the same transaction as the change.
        await service.complete(session, resolution.record_id, status_code, payload)
        await session.commit()
    except BaseException:
        await session.rollback()
        if resolution.record_id is not None:
            await service.release(resolution.record_id)
        raise
    return JSONResponse(status_code=status_code, content=payload)
