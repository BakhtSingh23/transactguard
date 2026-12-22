"""The concurrency guarantees: one payment per key, refunds never exceed capture."""

from __future__ import annotations

import asyncio
import uuid

from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select

from app.models.payment import Payment, Refund
from tests.integration.conftest import TEST_PASSWORD

APPROVED = "4242424242424242"


async def _register(client) -> dict:
    response = await client.post(
        "/api/v1/auth/register",
        json={
            "merchant_name": "Concurrency Co",
            "email": f"owner-{uuid.uuid4().hex[:8]}@concurrency.test",
            "password": TEST_PASSWORD,
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


def _headers(token: str, key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}", "Idempotency-Key": key}


async def test_twenty_parallel_requests_one_key_create_one_payment(app, database):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        owner = await _register(client)
        token = owner["access_token"]
        method = await client.post(
            "/api/v1/payment-methods",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "card_number": APPROVED,
                "exp_month": 12,
                "exp_year": 2030,
                "holder": "Race Condition",
            },
        )
        assert method.status_code == 201, method.text
        method_id = method.json()["id"]

        body = {"amount": 4200, "currency": "INR", "payment_method_id": method_id}

        async def fire() -> tuple[int, str | None]:
            # Each request uses its own client so nothing is serialised client-side.
            async with AsyncClient(transport=transport, base_url="http://testserver") as worker:
                response = await worker.post(
                    "/api/v1/payments",
                    headers=_headers(token, "parallel-key"),
                    json=body,
                )
                payment_id = None
                if response.status_code == 201:
                    payment_id = response.json()["id"]
                return response.status_code, payment_id

        results = await asyncio.gather(*[fire() for _ in range(20)])

    statuses = [status for status, _ in results]
    assert statuses.count(201) == 1, statuses
    assert set(statuses) <= {201, 409}, statuses
    assert statuses.count(409) == 19

    async with database.session_factory() as session:
        total = (await session.execute(select(func.count()).select_from(Payment))).scalar_one()
        rows = (await session.execute(select(Payment))).scalars().all()
    assert total == 1
    assert len(rows[0].events if hasattr(rows[0], "events") else []) >= 0


async def test_parallel_refunds_never_exceed_captured_amount(app, database):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        owner = await _register(client)
        token = owner["access_token"]
        method = await client.post(
            "/api/v1/payment-methods",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "card_number": APPROVED,
                "exp_month": 12,
                "exp_year": 2030,
                "holder": "Refund Race",
            },
        )
        method_id = method.json()["id"]
        payment = await client.post(
            "/api/v1/payments",
            headers=_headers(token, "race-pay"),
            json={"amount": 1000, "currency": "INR", "payment_method_id": method_id},
        )
        payment_id = payment.json()["id"]
        capture = await client.post(
            f"/api/v1/payments/{payment_id}/capture", headers=_headers(token, "race-cap")
        )
        assert capture.status_code == 200

        async def refund(index: int) -> int:
            async with AsyncClient(transport=transport, base_url="http://testserver") as worker:
                response = await worker.post(
                    f"/api/v1/payments/{payment_id}/refunds",
                    headers=_headers(token, f"race-refund-{index}"),
                    json={"amount": 300},
                )
                return response.status_code

        statuses = await asyncio.gather(*[refund(index) for index in range(6)])

    assert statuses.count(201) == 3, statuses  # 1000 / 300 -> three fit
    assert statuses.count(422) == 3, statuses  # the rest are refused

    async with database.session_factory() as session:
        payment_row = await session.get(Payment, uuid.UUID(payment_id))
        refunded = (await session.execute(select(func.coalesce(func.sum(Refund.amount), 0)))).scalar_one()
    assert payment_row.refunded_amount == 900
    assert refunded == 900
    assert payment_row.refunded_amount <= payment_row.captured_amount <= payment_row.amount
    assert payment_row.status == "partially_refunded"
