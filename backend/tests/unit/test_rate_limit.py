from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from app.core.rate_limit import (
    BucketState,
    MemoryRateLimiter,
    advance,
    refill_per_second,
    take,
)

NOW = datetime(2026, 12, 22, 12, 0, 0, tzinfo=timezone.utc)


def test_refill_rate():
    assert refill_per_second(60) == 1.0
    assert refill_per_second(120) == 2.0
    assert refill_per_second(5) == pytest.approx(5 / 60)


def test_full_bucket_allows_limit_requests():
    state = BucketState(tokens=5.0, updated_at=NOW)
    rate = refill_per_second(5)
    for _ in range(5):
        state, decision = take(state, NOW, 5.0, rate)
        assert decision.allowed is True
    state, decision = take(state, NOW, 5.0, rate)
    assert decision.allowed is False
    assert decision.retry_after_seconds >= 1


def test_bucket_refills_over_time():
    state = BucketState(tokens=0.0, updated_at=NOW)
    rate = refill_per_second(60)  # one token per second
    later = NOW + timedelta(seconds=3)
    state, decision = take(state, later, 60.0, rate)
    assert decision.allowed is True
    assert decision.remaining == 2


def test_bucket_never_exceeds_capacity():
    state = BucketState(tokens=0.0, updated_at=NOW)
    filled = advance(state, NOW + timedelta(hours=1), 5.0, refill_per_second(5))
    assert filled.tokens == 5.0


def test_retry_after_matches_deficit():
    state = BucketState(tokens=0.0, updated_at=NOW)
    rate = refill_per_second(60)  # 1/sec
    _state, decision = take(state, NOW, 60.0, rate)
    assert decision.allowed is False
    assert decision.retry_after_seconds == 1


def test_clock_going_backwards_does_not_add_tokens():
    state = BucketState(tokens=2.0, updated_at=NOW)
    filled = advance(state, NOW - timedelta(seconds=30), 5.0, 1.0)
    assert filled.tokens == 2.0


def test_memory_limiter_enforces_and_recovers():
    limiter = MemoryRateLimiter()

    async def scenario():
        decisions = [await limiter.consume("k", 3) for _ in range(4)]
        return decisions

    decisions = asyncio.run(scenario())
    assert [d.allowed for d in decisions] == [True, True, True, False]
    assert decisions[-1].retry_after_seconds >= 1
    assert decisions[0].limit == 3


def test_memory_limiter_keys_are_independent():
    limiter = MemoryRateLimiter()

    async def scenario():
        a = [await limiter.consume("a", 1) for _ in range(2)]
        b = await limiter.consume("b", 1)
        return a, b

    a, b = asyncio.run(scenario())
    assert a[0].allowed is True and a[1].allowed is False
    assert b.allowed is True
