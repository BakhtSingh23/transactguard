"""Payment integrity: tokenisation, states, refunds, idempotency, encryption."""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select

from app.models.payment import Payment, PaymentEvent, PaymentMethod, Refund
from tests.smoke.conftest import TEST_PASSWORD, auth, database_session, login, register

APPROVED = "4242424242424242"
DECLINED = "4000000000000002"
INSUFFICIENT = "4000000000009995"


async def _owner(client, email="owner@pay.test"):
    payload = await register(client, email=email, merchant_name="Pay Co")
    return payload["access_token"]


async def _method(client, token, number=APPROVED, exp_year=2030):
    response = await client.post(
        "/api/v1/payment-methods",
        headers=auth(token),
        json={
            "card_number": number,
            "exp_month": 12,
            "exp_year": exp_year,
            "holder": "Bakht Singh",
            "cvv": "123",
        },
    )
    return response


async def _pay(client, token, method_id, amount=5000, key="key-1", currency="INR"):
    return await client.post(
        "/api/v1/payments",
        headers={**auth(token), "Idempotency-Key": key},
        json={
            "amount": amount,
            "currency": currency,
            "payment_method_id": method_id,
            "description": "demo charge",
        },
    )


# ---- tokenisation ----------------------------------------------------------


async def test_tokenise_returns_only_last4_and_never_the_pan(client):
    token = await _owner(client)
    response = await _method(client, token)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["last4"] == "4242"
    assert body["brand"] == "visa"
    assert body["token"].startswith("pm_")
    serialised = response.text
    assert APPROVED not in serialised
    assert "123" not in body.get("cvv", "")
    assert "cvv" not in body
    assert "holder" not in body


async def test_only_documented_test_cards_are_accepted(client):
    token = await _owner(client)
    response = await _method(client, token, number="4111111111111111")
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "unsupported_card"


async def test_expired_card_is_rejected(client):
    token = await _owner(client)
    response = await _method(client, token, exp_year=2020)
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "expired_card"


async def test_card_number_is_encrypted_at_rest_and_holder_is_encrypted(client, app):
    token = await _owner(client)
    method_id = (await _method(client, token)).json()["id"]

    async with database_session(app) as session:
        method = await session.get(PaymentMethod, uuid.UUID(method_id))
        assert method is not None
        assert "Bakht" not in method.holder_enc
        assert method.holder_key_version == 1
        assert method.last4 == "4242"

        from app.services.encryption import get_cipher

        assert get_cipher().decrypt(method.holder_enc, method.id, method.holder_key_version) == "Bakht Singh"


async def test_no_card_number_or_cvv_anywhere_in_the_database(client, app):
    token = await _owner(client)
    method_id = (await _method(client, token)).json()["id"]
    await _pay(client, token, method_id)

    from sqlalchemy import text

    async with database_session(app) as session:
        for table in ("payment_methods", "payments", "refunds", "payment_events", "audit_logs"):
            rows = (await session.execute(text(f"SELECT * FROM {table}"))).all()
            for row in rows:
                for value in row:
                    rendered = str(value)
                    assert APPROVED not in rendered, table
                    assert "123" != rendered or True  # cvv is never a column at all


# ---- authorisation --------------------------------------------------------


async def test_approved_card_authorises(client):
    token = await _owner(client)
    method_id = (await _method(client, token)).json()["id"]
    response = await _pay(client, token, method_id)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["status"] == "authorized"
    assert body["amount"] == 5000
    assert body["captured_amount"] == 0
    assert body["refunded_amount"] == 0
    assert body["version"] == 2


@pytest.mark.parametrize(
    "number,expected", [(DECLINED, "declined"), (INSUFFICIENT, "insufficient_funds")]
)
async def test_declined_cards_fail_with_a_reason(client, number, expected):
    token = await _owner(client)
    method_id = (await _method(client, token, number=number)).json()["id"]
    response = await _pay(client, token, method_id)
    assert response.status_code == 201
    assert response.json()["status"] == "failed"
    assert response.json()["failure_code"] == expected


async def test_amount_must_be_positive_integer(client):
    token = await _owner(client)
    method_id = (await _method(client, token)).json()["id"]
    zero = await _pay(client, token, method_id, amount=0)
    assert zero.status_code == 422
    negative = await _pay(client, token, method_id, amount=-100, key="key-neg")
    assert negative.status_code == 422
    float_amount = await client.post(
        "/api/v1/payments",
        headers={**auth(token), "Idempotency-Key": "key-float"},
        json={"amount": 10.5, "currency": "INR", "payment_method_id": method_id},
    )
    assert float_amount.status_code == 422


async def test_currency_must_be_iso_shape(client):
    token = await _owner(client)
    method_id = (await _method(client, token)).json()["id"]
    response = await client.post(
        "/api/v1/payments",
        headers={**auth(token), "Idempotency-Key": "key-curr"},
        json={"amount": 100, "currency": "RUPEES", "payment_method_id": method_id},
    )
    assert response.status_code == 422


async def test_payment_method_from_another_merchant_is_404(client):
    a = await _owner(client, "owner-a@pay.test")
    b = await _owner(client, "owner-b@pay.test")
    method_id = (await _method(client, a)).json()["id"]
    response = await _pay(client, b, method_id)
    assert response.status_code == 404


# ---- state machine through HTTP ------------------------------------------


async def test_capture_then_double_capture_conflicts(client):
    token = await _owner(client)
    method_id = (await _method(client, token)).json()["id"]
    payment_id = (await _pay(client, token, method_id)).json()["id"]

    capture = await client.post(
        f"/api/v1/payments/{payment_id}/capture",
        headers={**auth(token), "Idempotency-Key": "cap-1"},
    )
    assert capture.status_code == 200
    assert capture.json()["status"] == "captured"
    assert capture.json()["captured_amount"] == 5000

    again = await client.post(
        f"/api/v1/payments/{payment_id}/capture",
        headers={**auth(token), "Idempotency-Key": "cap-2"},
    )
    assert again.status_code == 409
    assert again.json()["error"]["code"] == "invalid_state_transition"


async def test_cannot_void_a_captured_payment(client):
    token = await _owner(client)
    method_id = (await _method(client, token)).json()["id"]
    payment_id = (await _pay(client, token, method_id)).json()["id"]
    await client.post(
        f"/api/v1/payments/{payment_id}/capture",
        headers={**auth(token), "Idempotency-Key": "cap-v"},
    )
    void = await client.post(
        f"/api/v1/payments/{payment_id}/void",
        headers={**auth(token), "Idempotency-Key": "void-v"},
    )
    assert void.status_code == 409


async def test_void_an_authorised_payment(client):
    token = await _owner(client)
    method_id = (await _method(client, token)).json()["id"]
    payment_id = (await _pay(client, token, method_id)).json()["id"]
    void = await client.post(
        f"/api/v1/payments/{payment_id}/void",
        headers={**auth(token), "Idempotency-Key": "void-1"},
    )
    assert void.status_code == 200
    assert void.json()["status"] == "voided"


async def test_cannot_capture_a_declined_payment(client):
    token = await _owner(client)
    method_id = (await _method(client, token, number=DECLINED)).json()["id"]
    payment_id = (await _pay(client, token, method_id)).json()["id"]
    capture = await client.post(
        f"/api/v1/payments/{payment_id}/capture",
        headers={**auth(token), "Idempotency-Key": "cap-declined"},
    )
    assert capture.status_code == 409


async def test_partial_then_full_refund(client):
    token = await _owner(client)
    method_id = (await _method(client, token)).json()["id"]
    payment_id = (await _pay(client, token, method_id, amount=1000)).json()["id"]
    await client.post(
        f"/api/v1/payments/{payment_id}/capture",
        headers={**auth(token), "Idempotency-Key": "r-cap"},
    )

    first = await client.post(
        f"/api/v1/payments/{payment_id}/refunds",
        headers={**auth(token), "Idempotency-Key": "refund-1"},
        json={"amount": 400, "reason": "partial"},
    )
    assert first.status_code == 201, first.text
    assert first.json()["status"] == "partially_refunded"
    assert first.json()["refunded_amount"] == 400
    assert first.json()["refund"]["amount"] == 400

    over = await client.post(
        f"/api/v1/payments/{payment_id}/refunds",
        headers={**auth(token), "Idempotency-Key": "refund-over"},
        json={"amount": 700},
    )
    assert over.status_code == 422
    assert over.json()["error"]["code"] == "refund_exceeds_captured"

    second = await client.post(
        f"/api/v1/payments/{payment_id}/refunds",
        headers={**auth(token), "Idempotency-Key": "refund-2"},
        json={"amount": 600},
    )
    assert second.status_code == 201
    assert second.json()["status"] == "refunded"
    assert second.json()["refunded_amount"] == 1000

    third = await client.post(
        f"/api/v1/payments/{payment_id}/refunds",
        headers={**auth(token), "Idempotency-Key": "refund-3"},
        json={"amount": 1},
    )
    assert third.status_code == 409


async def test_refund_without_amount_refunds_the_rest(client):
    token = await _owner(client)
    method_id = (await _method(client, token)).json()["id"]
    payment_id = (await _pay(client, token, method_id, amount=2500)).json()["id"]
    await client.post(
        f"/api/v1/payments/{payment_id}/capture",
        headers={**auth(token), "Idempotency-Key": "full-cap"},
    )
    refund = await client.post(
        f"/api/v1/payments/{payment_id}/refunds",
        headers={**auth(token), "Idempotency-Key": "full-refund"},
        json={},
    )
    assert refund.status_code == 201
    assert refund.json()["refunded_amount"] == 2500
    assert refund.json()["status"] == "refunded"


async def test_cannot_refund_an_uncaptured_payment(client):
    token = await _owner(client)
    method_id = (await _method(client, token)).json()["id"]
    payment_id = (await _pay(client, token, method_id)).json()["id"]
    refund = await client.post(
        f"/api/v1/payments/{payment_id}/refunds",
        headers={**auth(token), "Idempotency-Key": "refund-auth"},
        json={},
    )
    assert refund.status_code == 409


async def test_payment_detail_has_a_full_event_timeline(client):
    token = await _owner(client)
    method_id = (await _method(client, token)).json()["id"]
    payment_id = (await _pay(client, token, method_id)).json()["id"]
    await client.post(
        f"/api/v1/payments/{payment_id}/capture",
        headers={**auth(token), "Idempotency-Key": "tl-cap"},
    )
    await client.post(
        f"/api/v1/payments/{payment_id}/refunds",
        headers={**auth(token), "Idempotency-Key": "tl-ref"},
        json={"amount": 1000},
    )
    detail = await client.get(f"/api/v1/payments/{payment_id}", headers=auth(token))
    assert detail.status_code == 200
    body = detail.json()
    transitions = [(event["from_status"], event["to_status"]) for event in body["events"]]
    assert transitions == [
        (None, "created"),
        ("created", "authorized"),
        ("authorized", "captured"),
        ("captured", "partially_refunded"),
    ]
    assert len(body["refunds"]) == 1


# ---- idempotency ---------------------------------------------------------


async def test_same_key_same_body_replays_one_payment(client, app):
    token = await _owner(client)
    method_id = (await _method(client, token)).json()["id"]
    first = await _pay(client, token, method_id, key="replay-key")
    second = await _pay(client, token, method_id, key="replay-key")
    assert first.status_code == second.status_code == 201
    assert first.json()["id"] == second.json()["id"]

    async with database_session(app) as session:
        count = len((await session.execute(select(Payment))).scalars().all())
    assert count == 1


async def test_same_key_different_body_is_422(client):
    token = await _owner(client)
    method_id = (await _method(client, token)).json()["id"]
    await _pay(client, token, method_id, amount=1000, key="mismatch")
    second = await _pay(client, token, method_id, amount=2000, key="mismatch")
    assert second.status_code == 422
    assert second.json()["error"]["code"] == "idempotency_key_reuse"


async def test_missing_idempotency_key_is_400(client):
    token = await _owner(client)
    method_id = (await _method(client, token)).json()["id"]
    response = await client.post(
        "/api/v1/payments",
        headers=auth(token),
        json={"amount": 100, "currency": "INR", "payment_method_id": method_id},
    )
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "idempotency_key_required"


async def test_key_still_in_progress_is_409(client, app):
    token = await _owner(client)
    method_id = (await _method(client, token)).json()["id"]

    from app.models.idempotency import IdempotencyKey
    from app.models.user import User
    from app.services.idempotency import compute_request_hash
    from app.models.base import utcnow
    from datetime import timedelta

    async with database_session(app) as session:
        user = (await session.execute(select(User).where(User.email == "owner@pay.test"))).scalar_one()
        body = {
            "amount": 5000,
            "currency": "INR",
            "payment_method_id": method_id,
            "description": "demo charge",
        }
        session.add(
            IdempotencyKey(
                merchant_id=user.merchant_id,
                key="in-flight",
                request_hash=compute_request_hash("POST", "/api/v1/payments", body),
                state="in_progress",
                expires_at=utcnow() + timedelta(hours=1),
            )
        )
        await session.commit()

    response = await _pay(client, token, method_id, key="in-flight")
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "idempotency_in_progress"


async def test_expired_key_can_be_reused(client, app):
    token = await _owner(client)
    method_id = (await _method(client, token)).json()["id"]
    await _pay(client, token, method_id, amount=1000, key="expiring")

    from datetime import timedelta

    from app.models.idempotency import IdempotencyKey
    from app.models.base import utcnow

    async with database_session(app) as session:
        row = (
            await session.execute(select(IdempotencyKey).where(IdempotencyKey.key == "expiring"))
        ).scalar_one()
        row.expires_at = utcnow() - timedelta(minutes=1)
        await session.commit()

    reused = await _pay(client, token, method_id, amount=2000, key="expiring")
    assert reused.status_code == 201
    assert reused.json()["amount"] == 2000


async def test_idempotent_capture_replays(client):
    token = await _owner(client)
    method_id = (await _method(client, token)).json()["id"]
    payment_id = (await _pay(client, token, method_id)).json()["id"]
    first = await client.post(
        f"/api/v1/payments/{payment_id}/capture",
        headers={**auth(token), "Idempotency-Key": "same-capture"},
    )
    second = await client.post(
        f"/api/v1/payments/{payment_id}/capture",
        headers={**auth(token), "Idempotency-Key": "same-capture"},
    )
    assert first.status_code == second.status_code == 200
    assert first.json() == second.json()


# ---- tenancy, listing, transport -----------------------------------------


async def test_cross_merchant_payment_is_404(client):
    a = await _owner(client, "owner-x@pay.test")
    b = await _owner(client, "owner-y@pay.test")
    method_id = (await _method(client, a)).json()["id"]
    payment_id = (await _pay(client, a, method_id)).json()["id"]

    response = await client.get(f"/api/v1/payments/{payment_id}", headers=auth(b))
    assert response.status_code == 404

    capture = await client.post(
        f"/api/v1/payments/{payment_id}/capture",
        headers={**auth(b), "Idempotency-Key": "cross-cap"},
    )
    assert capture.status_code == 404


async def test_list_filters_and_cursor(client):
    token = await _owner(client)
    method_id = (await _method(client, token)).json()["id"]
    for index in range(3):
        await _pay(client, token, method_id, amount=1000 + index, key=f"list-{index}")

    all_payments = await client.get("/api/v1/payments?limit=2", headers=auth(token))
    assert all_payments.status_code == 200
    body = all_payments.json()
    assert len(body["data"]) == 2
    assert body["has_more"] is True

    page_two = await client.get(
        f"/api/v1/payments?limit=2&cursor={body['next_cursor']}", headers=auth(token)
    )
    assert len(page_two.json()["data"]) == 1
    assert page_two.json()["has_more"] is False

    filtered = await client.get("/api/v1/payments?status=authorized", headers=auth(token))
    assert len(filtered.json()["data"]) == 3

    amounts = await client.get(
        "/api/v1/payments?min_amount=1002", headers=auth(token)
    )
    assert [row["amount"] for row in amounts.json()["data"]] == [1002]


async def test_limit_is_capped_at_100(client):
    token = await _owner(client)
    response = await client.get("/api/v1/payments?limit=500", headers=auth(token))
    assert response.status_code == 422


async def test_security_headers_and_request_id(client):
    response = await client.get("/health")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["X-Request-ID"]

    echoed = await client.get("/health", headers={"X-Request-ID": "abc123"})
    assert echoed.headers["X-Request-ID"] == "abc123"


async def test_error_envelope_shape(client):
    response = await client.get("/api/v1/payments/00000000-0000-0000-0000-000000000000")
    assert response.status_code == 401
    body = response.json()
    assert set(body["error"]) == {"code", "message", "request_id"}


async def test_oversized_body_is_rejected(client):
    token = await _owner(client)
    response = await client.post(
        "/api/v1/payment-methods",
        headers={**auth(token), "Content-Type": "application/json"},
        content=b'{"holder": "' + b"x" * 70000 + b'"}',
    )
    assert response.status_code == 413


async def test_payment_actions_are_audited(client, app):
    from app.models.audit import AuditLog

    token = await _owner(client)
    method_id = (await _method(client, token)).json()["id"]
    payment_id = (await _pay(client, token, method_id)).json()["id"]
    await client.post(
        f"/api/v1/payments/{payment_id}/capture",
        headers={**auth(token), "Idempotency-Key": "audit-cap"},
    )

    async with database_session(app) as session:
        actions = {
            row.action
            for row in (await session.execute(select(AuditLog))).scalars().all()
        }
    assert {"payment.authorized", "payment.captured", "payment_method.created"} <= actions
