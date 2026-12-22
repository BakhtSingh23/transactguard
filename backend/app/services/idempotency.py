"""Idempotent writes.

The (merchant_id, key) unique constraint decides which request wins. The
in_progress row is committed before the work starts so a concurrent request
with the same key sees it and gets 409 rather than doing the work twice. The
finished response is written in the same transaction as the payment change.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.errors import AppError, ConflictError
from app.models.base import utcnow
from app.models.idempotency import IdempotencyKey

KEY_MAX_LENGTH = 255


def canonical_body(body: Any) -> bytes:
    return json.dumps(
        body if body is not None else {},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    ).encode("utf-8")


def compute_request_hash(method: str, path: str, body: Any) -> str:
    material = b"\n".join(
        [method.upper().encode("utf-8"), path.encode("utf-8"), canonical_body(body)]
    )
    return hashlib.sha256(material).hexdigest()


def validate_key(key: str | None) -> str:
    if not key or not key.strip():
        raise AppError("idempotency_key_required", "Idempotency-Key header is required.", 400)
    if len(key) > KEY_MAX_LENGTH:
        raise AppError("idempotency_key_invalid", "Idempotency-Key is too long.", 400)
    return key


@dataclass
class Resolution:
    replay: bool
    status: int | None = None
    body: dict[str, Any] | None = None
    record_id: uuid.UUID | None = None


class IdempotencyService:
    def __init__(self, session_factory: async_sessionmaker[AsyncSession], ttl_seconds: int) -> None:
        self._session_factory = session_factory
        self._ttl = ttl_seconds

    async def begin(
        self, *, merchant_id: uuid.UUID, key: str, request_hash: str
    ) -> Resolution:
        now = utcnow()
        async with self._session_factory() as session:
            # Expired keys are invisible: drop them so the key can be reused.
            await session.execute(
                delete(IdempotencyKey).where(
                    IdempotencyKey.merchant_id == merchant_id,
                    IdempotencyKey.key == key,
                    IdempotencyKey.expires_at <= now,
                )
            )
            await session.commit()

            record = IdempotencyKey(
                merchant_id=merchant_id,
                key=key,
                request_hash=request_hash,
                state="in_progress",
                expires_at=now + timedelta(seconds=self._ttl),
            )
            session.add(record)
            try:
                await session.commit()
            except IntegrityError:
                await session.rollback()
                existing = (
                    await session.execute(
                        select(IdempotencyKey).where(
                            IdempotencyKey.merchant_id == merchant_id,
                            IdempotencyKey.key == key,
                        )
                    )
                ).scalar_one_or_none()
                if existing is None:
                    raise ConflictError(
                        "This request is being processed. Retry shortly.",
                        code="idempotency_in_progress",
                    ) from None
                if existing.request_hash != request_hash:
                    raise AppError(
                        "idempotency_key_reuse",
                        "This Idempotency-Key was already used with a different request.",
                        422,
                    ) from None
                if existing.state == "completed":
                    return Resolution(
                        replay=True,
                        status=existing.response_status,
                        body=existing.response_body,
                        record_id=existing.id,
                    )
                raise ConflictError(
                    "A request with this Idempotency-Key is still in progress.",
                    code="idempotency_in_progress",
                ) from None
            return Resolution(replay=False, record_id=record.id)

    async def complete(
        self,
        session: AsyncSession,
        record_id: uuid.UUID,
        status_code: int,
        body: dict[str, Any],
    ) -> None:
        """Called inside the caller's transaction, alongside the write."""
        record = await session.get(IdempotencyKey, record_id)
        if record is None:  # pragma: no cover - defensive
            return
        record.state = "completed"
        record.response_status = status_code
        record.response_body = body
        record.updated_at = utcnow()
        await session.flush()

    async def release(self, record_id: uuid.UUID) -> None:
        """Drop a key whose work failed, so the client can retry."""
        async with self._session_factory() as session:
            await session.execute(delete(IdempotencyKey).where(IdempotencyKey.id == record_id))
            await session.commit()
