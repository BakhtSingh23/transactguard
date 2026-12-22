"""Token-bucket rate limiting.

The bucket math lives in pure functions so it can be tested without a database.
Two stores implement the same contract: PostgreSQL (the real one) and an
in-memory store used by the SQLite smoke harness and unit tests.
"""

from __future__ import annotations

import asyncio
import math
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Protocol

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from app.core.config import get_settings
from app.core.errors import RateLimitedError


@dataclass(frozen=True)
class BucketState:
    tokens: float
    updated_at: datetime


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    limit: int
    remaining: int
    retry_after_seconds: int


def refill_per_second(limit_per_minute: int) -> float:
    if limit_per_minute <= 0:
        raise ValueError("limit_per_minute must be positive")
    return limit_per_minute / 60.0


def advance(state: BucketState, now: datetime, capacity: float, rate: float) -> BucketState:
    """Add tokens for elapsed time, capped at the bucket capacity."""
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    updated = state.updated_at
    if updated.tzinfo is None:
        updated = updated.replace(tzinfo=timezone.utc)
    elapsed = max(0.0, (now - updated).total_seconds())
    return BucketState(tokens=min(capacity, state.tokens + elapsed * rate), updated_at=now)


def take(
    state: BucketState,
    now: datetime,
    capacity: float,
    rate: float,
    cost: float = 1.0,
) -> tuple[BucketState, RateLimitDecision]:
    filled = advance(state, now, capacity, rate)
    tokens = filled.tokens - cost
    allowed = tokens >= 0
    if tokens < 0:
        retry = math.ceil(-tokens / rate) if rate > 0 else 60
    else:
        retry = 0
    decision = RateLimitDecision(
        allowed=allowed,
        limit=int(capacity),
        remaining=max(0, int(tokens)),
        retry_after_seconds=max(0, retry),
    )
    return BucketState(tokens=tokens, updated_at=filled.updated_at), decision


class RateLimiter(Protocol):
    async def consume(self, key: str, limit_per_minute: int, cost: float = 1.0) -> RateLimitDecision: ...


class MemoryRateLimiter:
    """In-process buckets. Only for tests and the local SQLite smoke harness."""

    def __init__(self) -> None:
        self._buckets: dict[str, BucketState] = {}
        self._lock = asyncio.Lock()

    async def consume(self, key: str, limit_per_minute: int, cost: float = 1.0) -> RateLimitDecision:
        rate = refill_per_second(limit_per_minute)
        now = datetime.now(timezone.utc)
        async with self._lock:
            state = self._buckets.get(key) or BucketState(tokens=float(limit_per_minute), updated_at=now)
            new_state, decision = take(state, now, float(limit_per_minute), rate, cost)
            self._buckets[key] = new_state
        return decision

    def reset(self) -> None:
        self._buckets.clear()


_UPSERT = text(
    """
    INSERT INTO rate_limit_buckets (key, tokens, updated_at)
    VALUES (:key, :capacity - :cost, now())
    ON CONFLICT (key) DO UPDATE
       SET tokens = LEAST(
               :capacity,
               rate_limit_buckets.tokens
                 + EXTRACT(EPOCH FROM (now() - rate_limit_buckets.updated_at)) * :rate
           ) - :cost,
           updated_at = now()
    RETURNING tokens
    """
)


class PostgresRateLimiter:
    """Atomic single-statement upsert; the row lock makes concurrent calls safe."""

    def __init__(self, engine: AsyncEngine) -> None:
        self._session_factory = async_sessionmaker(engine, expire_on_commit=False)

    async def consume(self, key: str, limit_per_minute: int, cost: float = 1.0) -> RateLimitDecision:
        rate = refill_per_second(limit_per_minute)
        capacity = float(limit_per_minute)
        async with self._session_factory() as session:  # type: AsyncSession
            result = await session.execute(
                _UPSERT,
                {"key": key, "capacity": capacity, "rate": rate, "cost": cost},
            )
            tokens = float(result.scalar_one())
            await session.commit()
        allowed = tokens >= 0
        retry = 0 if allowed else math.ceil(-tokens / rate)
        return RateLimitDecision(
            allowed=allowed,
            limit=int(capacity),
            remaining=max(0, int(tokens)),
            retry_after_seconds=max(0, retry),
        )


_limiter: RateLimiter | None = None


def set_rate_limiter(limiter: RateLimiter | None) -> None:
    global _limiter
    _limiter = limiter


def build_rate_limiter(database) -> RateLimiter:
    if database.url.startswith("sqlite"):
        return MemoryRateLimiter()
    return PostgresRateLimiter(database.engine)


def get_rate_limiter() -> RateLimiter:
    global _limiter
    if _limiter is None:
        from app.core.db import get_database

        _limiter = build_rate_limiter(get_database())
    return _limiter


async def enforce(key: str, limit_per_minute: int) -> None:
    """Consume one token or raise 429 with Retry-After."""
    from app.core.flawstate import get_flaws

    if get_flaws().enabled("FLAW_NO_RATE_LIMIT"):
        return
    decision = await get_rate_limiter().consume(key, limit_per_minute)
    if not decision.allowed:
        raise RateLimitedError(decision.retry_after_seconds)


def login_ip_key(ip: str) -> str:
    return f"login:ip:{ip}"


def login_email_key(email: str) -> str:
    import hashlib

    digest = hashlib.sha256(email.strip().lower().encode()).hexdigest()[:32]
    return f"login:email:{digest}"


def register_ip_key(ip: str) -> str:
    return f"register:ip:{ip}"


def merchant_write_key(merchant_id) -> str:
    return f"payment:merchant:{merchant_id}"


def user_key(user_id) -> str:
    return f"general:user:{user_id}"


def limits() -> dict[str, int]:
    settings = get_settings()
    return {
        "login": settings.RATE_LIMIT_LOGIN_PER_MINUTE,
        "register": settings.RATE_LIMIT_REGISTER_PER_MINUTE,
        "payment_write": settings.RATE_LIMIT_PAYMENT_WRITE_PER_MINUTE,
        "general": settings.RATE_LIMIT_GENERAL_PER_MINUTE,
    }
