"""Webhooks through the API and through the delivery worker."""

from __future__ import annotations

import hashlib
import hmac
import json
import uuid
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import select

from app.models.base import utcnow
from app.models.webhook import WebhookDelivery, WebhookEndpoint
from app.services.webhooks import (
    RETRY_DELAYS_SECONDS,
    process_due_deliveries,
    send_delivery,
    verify_signature,
)
from tests.smoke.conftest import TEST_PASSWORD, auth, database_session, login, register

MOCK_URL = "http://merchant_mock:9000/webhooks/demo"
SECRET = "whsec_smoke_test_secret_value"


@pytest.fixture(autouse=True)
def _stub_resolver(monkeypatch):
    """merchant_mock does not resolve on this machine; pretend it does."""
    import app.core.ssrf as ssrf

    def _resolve(host: str, port: int) -> tuple[str, ...]:
        if host == "merchant_mock":
            return ("172.18.0.7",)
        raise ssrf.SsrfError(f"host {host!r} does not resolve")

    monkeypatch.setattr(ssrf, "resolve_host", _resolve)


async def _owner(client, email="owner@hooks.test"):
    payload = await register(client, email=email, merchant_name="Hooks Co")
    return payload["access_token"]


async def _endpoint(client, token, url=MOCK_URL, events=("payment.captured",)):
    return await client.post(
        "/api/v1/webhook-endpoints",
        headers=auth(token),
        json={"url": url, "events": list(events), "description": "test receiver"},
    )


async def _paid(client, token, capture=True):
    method = await client.post(
        "/api/v1/payment-methods",
        headers=auth(token),
        json={
            "card_number": "4242424242424242",
            "exp_month": 12,
            "exp_year": 2030,
            "holder": "Hook Tester",
        },
    )
    payment = await client.post(
        "/api/v1/payments",
        headers={**auth(token), "Idempotency-Key": f"hook-{uuid.uuid4()}"},
        json={"amount": 1500, "currency": "INR", "payment_method_id": method.json()["id"]},
    )
    payment_id = payment.json()["id"]
    if capture:
        await client.post(
            f"/api/v1/payments/{payment_id}/capture",
            headers={**auth(token), "Idempotency-Key": f"cap-{uuid.uuid4()}"},
        )
    return payment_id


# ---- endpoint management ---------------------------------------------------


async def test_create_endpoint_returns_the_secret_once(client):
    token = await _owner(client)
    created = await _endpoint(client, token)
    assert created.status_code == 201, created.text
    body = created.json()
    assert body["secret"].startswith("whsec_")
    assert body["url"] == MOCK_URL
    assert body["events"] == ["payment.captured"]

    listing = await client.get("/api/v1/webhook-endpoints", headers=auth(token))
    assert listing.status_code == 200
    assert "secret" not in json.dumps(listing.json())


async def test_endpoint_outside_the_allowlist_is_refused(client):
    token = await _owner(client)
    response = await _endpoint(client, token, url="https://evil.test/collect")
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "webhook_url_not_allowed"


async def test_metadata_address_is_refused(client):
    token = await _owner(client)
    response = await _endpoint(client, token, url="http://169.254.169.254/latest")
    assert response.status_code == 422


async def test_duplicate_url_is_refused(client):
    token = await _owner(client)
    await _endpoint(client, token)
    again = await _endpoint(client, token)
    assert again.status_code == 409


async def test_unknown_event_type_is_refused(client):
    token = await _owner(client)
    response = await _endpoint(client, token, events=("payment.exploded",))
    assert response.status_code == 422


async def test_delete_disables_the_endpoint(client, app):
    token = await _owner(client)
    endpoint_id = (await _endpoint(client, token)).json()["id"]
    deleted = await client.delete(
        f"/api/v1/webhook-endpoints/{endpoint_id}", headers=auth(token)
    )
    assert deleted.status_code == 204

    async with database_session(app) as session:
        row = await session.get(WebhookEndpoint, uuid.UUID(endpoint_id))
        assert row is not None and row.active is False


async def test_staff_cannot_manage_webhooks(client):
    owner = await register(client, email="owner@hookstaff.test", merchant_name="Hook Staff Co")
    await client.post(
        "/api/v1/users",
        headers=auth(owner["access_token"]),
        json={"email": "staff@hookstaff.test", "password": TEST_PASSWORD, "role": "merchant_staff"},
    )
    staff = await login(client, "staff@hookstaff.test")
    response = await _endpoint(client, staff["access_token"])
    assert response.status_code == 403


async def test_cross_merchant_endpoint_is_404(client):
    a = await _owner(client, "owner-h1@hooks.test")
    b = await _owner(client, "owner-h2@hooks.test")
    endpoint_id = (await _endpoint(client, a)).json()["id"]
    response = await client.delete(
        f"/api/v1/webhook-endpoints/{endpoint_id}", headers=auth(b)
    )
    assert response.status_code == 404


# ---- outbox ----------------------------------------------------------------


async def test_capture_writes_a_delivery_in_the_same_transaction(client, app):
    token = await _owner(client)
    await _endpoint(client, token, events=("payment.captured", "payment.authorized"))
    payment_id = await _paid(client, token)

    listing = await client.get("/api/v1/webhook-deliveries", headers=auth(token))
    assert listing.status_code == 200
    deliveries = listing.json()["data"]
    types = sorted(row["event_type"] for row in deliveries)
    assert types == ["payment.authorized", "payment.captured"]
    assert all(row["status"] == "pending" for row in deliveries)
    assert all(row["payment_id"] == payment_id for row in deliveries)


async def test_no_delivery_for_an_unsubscribed_event(client):
    token = await _owner(client)
    await _endpoint(client, token, events=("payment.refunded",))
    await _paid(client, token)
    listing = await client.get("/api/v1/webhook-deliveries", headers=auth(token))
    assert listing.json()["data"] == []


# ---- delivery --------------------------------------------------------------


def _receiver(secret=SECRET, status_code=200, record=None):
    def handler(request: httpx.Request) -> httpx.Response:
        body = request.content
        if record is not None:
            record.append(
                {
                    "url": str(request.url),
                    "headers": dict(request.headers),
                    "body": body,
                    "followed_redirects": False,
                }
            )
        if status_code >= 300:
            return httpx.Response(status_code)
        verify_signature(
            secret, request.headers.get("X-TG-Signature", ""), body, now=utcnow()
        )
        return httpx.Response(200, json={"ok": True})

    return httpx.MockTransport(handler)


async def _pending_delivery(app):
    async with database_session(app) as session:
        return (
            await session.execute(select(WebhookDelivery).order_by(WebhookDelivery.created_at))
        ).scalars().first()


async def test_worker_delivers_a_correctly_signed_payload(client, app):
    token = await _owner(client)
    created = await _endpoint(client, token, events=("payment.captured",))
    await _paid(client, token)

    from app.core.db import get_database

    record: list[dict] = []
    client_http = httpx.AsyncClient(
        transport=_receiver(secret=created.json()["secret"], record=record),
        follow_redirects=False,
    )
    processed = await process_due_deliveries(
        get_database().session_factory, limit=10, client=client_http
    )
    await client_http.aclose()

    assert processed == 1
    assert len(record) == 1
    sent = record[0]
    assert sent["url"] == MOCK_URL
    assert sent["headers"]["x-tg-event-type"] == "payment.captured"
    assert sent["headers"]["x-tg-event-id"]
    # The body verifies against the endpoint secret that was shown once.
    verify_signature(
        created.json()["secret"], sent["headers"]["x-tg-signature"], sent["body"], now=utcnow()
    )
    payload = json.loads(sent["body"])
    assert payload["type"] == "payment.captured"
    assert payload["data"]["currency"] == "INR"

    delivery = await _pending_delivery(app)
    assert delivery.status == "delivered"
    assert delivery.attempts == 1
    assert delivery.delivered_at is not None


async def test_failed_delivery_is_rescheduled_on_the_retry_ladder(client, app):
    token = await _owner(client)
    endpoint = await _endpoint(client, token, events=("payment.captured",))
    endpoint_secret = endpoint.json()["secret"]
    await _paid(client, token)

    from app.core.db import get_database

    session_factory = get_database().session_factory
    http = httpx.AsyncClient(transport=_receiver(status_code=500), follow_redirects=False)
    await process_due_deliveries(session_factory, client=http)
    await http.aclose()

    delivery = await _pending_delivery(app)
    assert delivery.status == "pending"
    assert delivery.attempts == 1
    assert delivery.last_response_status == 500
    delta = delivery.next_attempt_at - delivery.last_attempt_at
    assert abs(delta.total_seconds() - RETRY_DELAYS_SECONDS[0]) < 5

    # A second failure waits longer, and a success finally closes it.
    async with session_factory() as session:
        row = await session.get(WebhookDelivery, delivery.id)
        row.next_attempt_at = utcnow()
        await session.commit()

    http = httpx.AsyncClient(transport=_receiver(status_code=503), follow_redirects=False)
    await process_due_deliveries(session_factory, client=http)
    await http.aclose()
    delivery = await _pending_delivery(app)
    assert delivery.attempts == 2
    assert abs((delivery.next_attempt_at - delivery.last_attempt_at).total_seconds() - 300) < 5

    async with session_factory() as session:
        row = await session.get(WebhookDelivery, delivery.id)
        row.next_attempt_at = utcnow()
        await session.commit()

    http = httpx.AsyncClient(transport=_receiver(secret=endpoint_secret), follow_redirects=False)
    await process_due_deliveries(session_factory, client=http)
    await http.aclose()
    delivery = await _pending_delivery(app)
    assert delivery.status == "delivered"
    assert delivery.attempts == 3


async def test_delivery_is_abandoned_after_the_ladder_runs_out(client, app):
    token = await _owner(client)
    await _endpoint(client, token, events=("payment.captured",))
    await _paid(client, token)

    from app.core.db import get_database

    session_factory = get_database().session_factory
    async with session_factory() as session:
        row = (
            await session.execute(select(WebhookDelivery))
        ).scalars().first()
        row.attempts = len(RETRY_DELAYS_SECONDS)
        row.next_attempt_at = utcnow()
        await session.commit()

    http = httpx.AsyncClient(transport=_receiver(status_code=500), follow_redirects=False)
    await process_due_deliveries(session_factory, client=http)
    await http.aclose()

    delivery = await _pending_delivery(app)
    assert delivery.status == "failed"
    assert delivery.attempts == len(RETRY_DELAYS_SECONDS) + 1


async def test_send_is_blocked_when_the_url_leaves_the_allowlist(client, app):
    token = await _owner(client)
    endpoint_id = (await _endpoint(client, token, events=("payment.captured",))).json()["id"]
    await _paid(client, token)

    # Someone rewrites the stored URL after creation: the send-time check must catch it.
    async with database_session(app) as session:
        endpoint = await session.get(WebhookEndpoint, uuid.UUID(endpoint_id))
        endpoint.url = "http://internal-admin:8080/collect"
        await session.commit()

        delivery = (
            await session.execute(select(WebhookDelivery))
        ).scalars().first()
        outcome = await send_delivery(delivery, endpoint, SECRET)
    assert outcome.status == "blocked"
    assert "allowlist" in (outcome.error or "")


async def test_retry_endpoint_requeues_a_failed_delivery(client, app):
    token = await _owner(client)
    await _endpoint(client, token, events=("payment.captured",))
    await _paid(client, token)

    from app.core.db import get_database

    session_factory = get_database().session_factory
    http = httpx.AsyncClient(transport=_receiver(status_code=500), follow_redirects=False)
    await process_due_deliveries(session_factory, client=http)
    await http.aclose()

    delivery = await _pending_delivery(app)
    retried = await client.post(
        f"/api/v1/webhook-deliveries/{delivery.id}/retry", headers=auth(token)
    )
    assert retried.status_code == 200
    body = retried.json()
    assert body["status"] == "pending"
    assert body["attempts"] == 0


async def test_retry_of_a_delivered_event_is_409(client, app):
    token = await _owner(client)
    endpoint = await _endpoint(client, token, events=("payment.captured",))
    await _paid(client, token)

    from app.core.db import get_database

    http = httpx.AsyncClient(
        transport=_receiver(secret=endpoint.json()["secret"]), follow_redirects=False
    )
    await process_due_deliveries(get_database().session_factory, client=http)
    await http.aclose()

    delivery = await _pending_delivery(app)
    response = await client.post(
        f"/api/v1/webhook-deliveries/{delivery.id}/retry", headers=auth(token)
    )
    assert response.status_code == 409


async def test_cross_merchant_delivery_is_404(client, app):
    a = await _owner(client, "owner-d1@hooks.test")
    b = await _owner(client, "owner-d2@hooks.test")
    await _endpoint(client, a, events=("payment.captured",))
    await _paid(client, a)

    delivery = await _pending_delivery(app)
    response = await client.post(
        f"/api/v1/webhook-deliveries/{delivery.id}/retry", headers=auth(b)
    )
    assert response.status_code == 404
