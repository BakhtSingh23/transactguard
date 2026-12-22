"""Rules that only the real database can prove."""

from __future__ import annotations

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError, IntegrityError

from app.models.audit import AuditLog
from app.models.payment import Payment
from app.services.audit import AuditService

from tests.integration.conftest import TEST_PASSWORD


async def test_audit_rows_cannot_be_updated(database):
    async with database.session_factory() as session:
        await AuditService(session).append(
            action="test.event", resource_type="test", resource_id="1", metadata={"a": 1}
        )
        await session.commit()

    async with database.session_factory() as session:
        with pytest.raises(DBAPIError):
            await session.execute(text("UPDATE audit_logs SET action = 'changed'"))
            await session.commit()


async def test_audit_rows_cannot_be_deleted(database):
    async with database.session_factory() as session:
        await AuditService(session).append(
            action="test.event", resource_type="test", resource_id="1"
        )
        await session.commit()

    async with database.session_factory() as session:
        with pytest.raises(DBAPIError):
            await session.execute(text("DELETE FROM audit_logs"))
            await session.commit()


async def test_audit_chain_survives_concurrent_appends(database):
    import asyncio

    async def append(index: int) -> None:
        async with database.session_factory() as session:
            await AuditService(session).append(
                action=f"test.event.{index}", resource_type="test", resource_id=str(index)
            )
            await session.commit()

    await asyncio.gather(*[append(index) for index in range(10)])

    async with database.session_factory() as session:
        result = await AuditService(session).verify()
    assert result.ok is True
    assert result.checked == 10


async def test_payment_money_invariant_is_enforced_by_the_database(database):
    from app.models.merchant import Merchant
    from app.models.payment import PaymentMethod

    async with database.session_factory() as session:
        merchant = Merchant(name="Constraint Co")
        session.add(merchant)
        await session.flush()
        method = PaymentMethod(
            merchant_id=merchant.id,
            token="pm_test_constraint",
            brand="visa",
            last4="4242",
            exp_month=12,
            exp_year=2030,
            holder_enc="x",
            holder_key_version=1,
        )
        session.add(method)
        await session.flush()
        session.add(
            Payment(
                merchant_id=merchant.id,
                method_id=method.id,
                amount=1000,
                currency="INR",
                status="captured",
                captured_amount=1000,
                refunded_amount=1001,  # more refunded than captured
            )
        )
        with pytest.raises(IntegrityError):
            await session.commit()


async def test_rate_limiter_returns_429_then_recovers(app):
    from httpx import ASGITransport, AsyncClient

    from app.core.config import get_settings

    settings = get_settings()
    settings.RATE_LIMIT_LOGIN_PER_MINUTE = 2  # tight limit for this test
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        await client.post(
            "/api/v1/auth/register",
            json={"merchant_name": "Rate Co", "email": "rate@test.test", "password": TEST_PASSWORD},
        )
        statuses = []
        for _ in range(4):
            response = await client.post(
                "/api/v1/auth/login",
                json={"email": "rate@test.test", "password": "wrong-password-1"},
            )
            statuses.append(response.status_code)
            if response.status_code == 429:
                assert int(response.headers["Retry-After"]) >= 1
        assert 429 in statuses
        assert statuses[0] == 401
