"""Hash-chained, append-only audit log.

hash = SHA-256( prev_hash + canonical_json(entry) )

Appends are serialised with a transaction-scoped advisory lock on PostgreSQL so
two concurrent writers cannot read the same head. On SQLite (smoke harness
only) the database write lock serialises them instead.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.base import utcnow

GENESIS_HASH = "0" * 64
AUDIT_LOCK_KEY = 771_004_201


class AuditIntegrityError(RuntimeError):
    pass


def _normalise_datetime(value: datetime) -> str:
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds")


def canonical_entry(entry: dict[str, Any]) -> dict[str, Any]:
    """The exact field set and ordering that gets hashed."""
    return {
        "id": str(entry["id"]),
        "seq": int(entry["seq"]),
        "actor_id": str(entry["actor_id"]) if entry.get("actor_id") else None,
        "action": entry["action"],
        "resource_type": entry["resource_type"],
        "resource_id": entry.get("resource_id"),
        "ip": entry.get("ip"),
        "request_id": entry.get("request_id"),
        "metadata": entry.get("metadata") or {},
        "created_at": _normalise_datetime(entry["created_at"]),
        "prev_hash": entry["prev_hash"],
    }


def canonical_json(entry: dict[str, Any]) -> str:
    return json.dumps(
        canonical_entry(entry),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )


def compute_hash(prev_hash: str, entry: dict[str, Any]) -> str:
    payload = f"{prev_hash}{canonical_json(entry)}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class AuditSink:
    """Writes audit rows in their own transaction.

    Used for events that must survive the request failing: denied
    permissions, failed logins, token reuse.
    """

    def __init__(self, session_factory) -> None:
        self._session_factory = session_factory

    async def record(self, **kwargs) -> None:
        async with self._session_factory() as session:
            await AuditService(session).append(**kwargs)
            await session.commit()


_sink: AuditSink | None = None


def get_audit_sink() -> AuditSink:
    global _sink
    if _sink is None:
        from app.core.db import get_database

        _sink = AuditSink(get_database().session_factory)
    return _sink


def set_audit_sink(sink: AuditSink | None) -> None:
    global _sink
    _sink = sink


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    checked: int
    head_seq: int
    first_broken_seq: int | None = None
    first_broken_id: str | None = None
    reason: str | None = None


class AuditService:
    def __init__(self, session: AsyncSession) -> None:
        self.session = session

    async def _lock(self) -> None:
        bind = self.session.get_bind()
        if bind.dialect.name == "postgresql":
            await self.session.execute(
                text("SELECT pg_advisory_xact_lock(:key)"), {"key": AUDIT_LOCK_KEY}
            )

    async def head(self) -> tuple[int, str]:
        row = (
            await self.session.execute(
                select(AuditLog.seq, AuditLog.hash).order_by(AuditLog.seq.desc()).limit(1)
            )
        ).first()
        if row is None:
            return 0, GENESIS_HASH
        return int(row[0]), str(row[1])

    async def append(
        self,
        *,
        action: str,
        resource_type: str,
        resource_id: str | uuid.UUID | None = None,
        actor_id: uuid.UUID | None = None,
        ip: str | None = None,
        request_id: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> AuditLog:
        await self._lock()
        head_seq, prev_hash = await self.head()
        entry = {
            "id": uuid.uuid4(),
            "seq": head_seq + 1,
            "actor_id": actor_id,
            "action": action,
            "resource_type": resource_type,
            "resource_id": str(resource_id) if resource_id is not None else None,
            "ip": ip,
            "request_id": request_id,
            "metadata": metadata or {},
            "created_at": utcnow(),
            "prev_hash": prev_hash,
        }
        digest = compute_hash(prev_hash, entry)
        row = AuditLog(
            id=entry["id"],
            seq=entry["seq"],
            actor_id=actor_id,
            action=action,
            resource_type=resource_type,
            resource_id=entry["resource_id"],
            ip=ip,
            request_id=request_id,
            metadata_=metadata or {},
            prev_hash=prev_hash,
            hash=digest,
            created_at=entry["created_at"],
        )
        self.session.add(row)
        await self.session.flush()
        return row

    async def verify(self) -> VerifyResult:
        rows = (
            await self.session.execute(select(AuditLog).order_by(AuditLog.seq.asc()))
        ).scalars().all()
        expected_prev = GENESIS_HASH
        expected_seq = 1
        for row in rows:
            if row.seq != expected_seq:
                return VerifyResult(
                    ok=False,
                    checked=expected_seq - 1,
                    head_seq=rows[-1].seq if rows else 0,
                    first_broken_seq=row.seq,
                    first_broken_id=str(row.id),
                    reason="sequence_gap",
                )
            if row.prev_hash != expected_prev:
                return VerifyResult(
                    ok=False,
                    checked=expected_seq - 1,
                    head_seq=rows[-1].seq,
                    first_broken_seq=row.seq,
                    first_broken_id=str(row.id),
                    reason="prev_hash_mismatch",
                )
            entry = {
                "id": row.id,
                "seq": row.seq,
                "actor_id": row.actor_id,
                "action": row.action,
                "resource_type": row.resource_type,
                "resource_id": row.resource_id,
                "ip": row.ip,
                "request_id": row.request_id,
                "metadata": row.metadata_,
                "created_at": row.created_at,
                "prev_hash": row.prev_hash,
            }
            if compute_hash(row.prev_hash, entry) != row.hash:
                return VerifyResult(
                    ok=False,
                    checked=expected_seq - 1,
                    head_seq=rows[-1].seq,
                    first_broken_seq=row.seq,
                    first_broken_id=str(row.id),
                    reason="hash_mismatch",
                )
            expected_prev = row.hash
            expected_seq += 1
        return VerifyResult(
            ok=True,
            checked=len(rows),
            head_seq=rows[-1].seq if rows else 0,
        )
