"""Signed webhook delivery with the outbox pattern.

A delivery row is written in the same transaction as the payment change, so a
webhook can never be lost and never announced for a payment that rolled back.
The worker sends it, retrying on the fixed schedule below.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import get_settings
from app.core.ssrf import SsrfError, validate_webhook_url
from app.models.base import utcnow
from app.models.payment import Payment
from app.models.webhook import WebhookDelivery, WebhookEndpoint

logger = logging.getLogger("transactguard.webhooks")

# 1 min, 5 min, 30 min, 2 h, 12 h, then failed.
RETRY_DELAYS_SECONDS = (60, 300, 1800, 7200, 43200)
SIGNATURE_TOLERANCE_SECONDS = 300
REQUEST_TIMEOUT_SECONDS = 10.0
MAX_STORED_RESPONSE_CHARS = 2000


class SignatureError(ValueError):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def sign_payload(secret: str, timestamp: int, body: bytes) -> str:
    signed = f"{timestamp}.".encode("utf-8") + body
    digest = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={digest}"


def parse_signature_header(header: str) -> tuple[int, str]:
    if not header or not isinstance(header, str):
        raise SignatureError("missing_signature")
    timestamp: int | None = None
    signature: str | None = None
    for part in header.split(","):
        key, _, value = part.strip().partition("=")
        if key == "t":
            try:
                timestamp = int(value)
            except ValueError as exc:
                raise SignatureError("malformed_timestamp") from exc
        elif key == "v1":
            signature = value
    if timestamp is None or not signature:
        raise SignatureError("malformed_signature")
    return timestamp, signature


def verify_signature(
    secret: str,
    header: str,
    body: bytes,
    *,
    now: datetime | None = None,
    tolerance_seconds: int = SIGNATURE_TOLERANCE_SECONDS,
) -> None:
    """Raise SignatureError unless the header is a fresh, correct signature."""
    timestamp, signature = parse_signature_header(header)
    current = now or utcnow()
    if current.tzinfo is None:
        current = current.replace(tzinfo=timezone.utc)
    age = abs(current.timestamp() - timestamp)
    if age > tolerance_seconds:
        raise SignatureError("timestamp_out_of_tolerance")
    expected = hmac.new(
        secret.encode("utf-8"), f"{timestamp}.".encode("utf-8") + body, hashlib.sha256
    ).hexdigest()
    # Constant-time comparison, and compare the full digest.
    if not hmac.compare_digest(expected, signature):
        raise SignatureError("signature_mismatch")


def canonical_body(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def build_event_payload(event_type: str, payment: Payment, event_id: uuid.UUID) -> dict[str, Any]:
    return {
        "id": str(event_id),
        "type": event_type,
        "created_at": utcnow().replace(microsecond=0).isoformat(),
        "data": {
            "payment_id": str(payment.id),
            "merchant_id": str(payment.merchant_id),
            "amount": payment.amount,
            "currency": payment.currency,
            "status": payment.status,
            "captured_amount": payment.captured_amount,
            "refunded_amount": payment.refunded_amount,
        },
    }


async def enqueue_event(
    session: AsyncSession,
    *,
    merchant_id: uuid.UUID,
    event_type: str,
    payment: Payment,
    now: datetime | None = None,
) -> list[WebhookDelivery]:
    """Write one delivery row per subscribed endpoint, inside the caller's transaction."""
    endpoints = (
        await session.execute(
            select(WebhookEndpoint).where(
                WebhookEndpoint.merchant_id == merchant_id,
                WebhookEndpoint.active.is_(True),
            )
        )
    ).scalars().all()

    created: list[WebhookDelivery] = []
    moment = now or utcnow()
    for endpoint in endpoints:
        if event_type not in (endpoint.events or []):
            continue
        event_id = uuid.uuid4()
        delivery = WebhookDelivery(
            endpoint_id=endpoint.id,
            event_id=event_id,
            event_type=event_type,
            payment_id=payment.id,
            payload=build_event_payload(event_type, payment, event_id),
            attempts=0,
            next_attempt_at=moment,
            status="pending",
        )
        session.add(delivery)
        created.append(delivery)
    if created:
        await session.flush()
    return created


@dataclass
class DeliveryOutcome:
    delivery_id: uuid.UUID
    status: str
    response_status: int | None
    error: str | None = None


async def claim_due_deliveries(
    session: AsyncSession, *, limit: int = 10, now: datetime | None = None
) -> list[WebhookDelivery]:
    moment = now or utcnow()
    stmt = (
        select(WebhookDelivery)
        .where(
            WebhookDelivery.status.in_(("pending", "delivering")),
            WebhookDelivery.next_attempt_at <= moment,
        )
        .order_by(WebhookDelivery.next_attempt_at.asc())
        .limit(limit)
    )
    bind = session.get_bind()
    if bind.dialect.name == "postgresql":
        stmt = stmt.with_for_update(skip_locked=True)
    return list((await session.execute(stmt)).scalars().all())


def next_attempt_at(attempts: int, now: datetime) -> datetime | None:
    """None means the delivery has exhausted its retries."""
    if attempts <= 0:
        return now
    if attempts > len(RETRY_DELAYS_SECONDS):
        return None
    return now + timedelta(seconds=RETRY_DELAYS_SECONDS[attempts - 1])


async def send_delivery(
    delivery: WebhookDelivery,
    endpoint: WebhookEndpoint,
    secret: str,
    *,
    client: httpx.AsyncClient | None = None,
) -> DeliveryOutcome:
    body = canonical_body(delivery.payload)
    try:
        validate_webhook_url(endpoint.url, get_settings().webhook_allowed_hosts)
    except SsrfError as exc:
        logger.warning("webhook blocked by url policy delivery=%s reason=%s", delivery.id, exc)
        return DeliveryOutcome(delivery.id, "blocked", None, str(exc))

    timestamp = int(utcnow().timestamp())
    headers = {
        "Content-Type": "application/json",
        "X-TG-Signature": sign_payload(secret, timestamp, body),
        "X-TG-Event-Id": str(delivery.event_id),
        "X-TG-Event-Type": delivery.event_type,
    }
    owned_client = client is None
    http_client = client or httpx.AsyncClient(
        timeout=REQUEST_TIMEOUT_SECONDS, follow_redirects=False
    )
    try:
        response = await http_client.post(endpoint.url, content=body, headers=headers)
    except httpx.HTTPError as exc:
        return DeliveryOutcome(delivery.id, "error", None, type(exc).__name__)
    finally:
        if owned_client:
            await http_client.aclose()

    if 200 <= response.status_code < 300:
        return DeliveryOutcome(delivery.id, "delivered", response.status_code)
    # A redirect is a failure, never followed.
    return DeliveryOutcome(delivery.id, "error", response.status_code, "non_2xx_response")


async def record_outcome(
    session: AsyncSession, delivery: WebhookDelivery, outcome: DeliveryOutcome, *, now: datetime | None = None
) -> None:
    moment = now or utcnow()
    delivery.attempts += 1
    delivery.last_attempt_at = moment
    delivery.last_response_status = outcome.response_status
    delivery.last_response_body = (outcome.error or "")[:MAX_STORED_RESPONSE_CHARS] or None
    if outcome.status == "delivered":
        delivery.status = "delivered"
        delivery.delivered_at = moment
        delivery.next_attempt_at = moment
        return
    following = next_attempt_at(delivery.attempts, moment)
    if following is None:
        delivery.status = "failed"
        delivery.next_attempt_at = moment
    else:
        delivery.status = "pending"
        delivery.next_attempt_at = following


async def process_due_deliveries(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    limit: int = 10,
    client: httpx.AsyncClient | None = None,
) -> int:
    """Worker entry point: claim, send, record. Returns how many were attempted."""
    from app.services.encryption import get_cipher

    settings = get_settings()
    cipher = get_cipher()
    processed = 0

    async with session_factory() as session:
        deliveries = await claim_due_deliveries(session, limit=limit)
        if not deliveries:
            return 0
        for delivery in deliveries:
            delivery.status = "delivering"
        await session.commit()

        owned = client is None
        http_client = client or httpx.AsyncClient(
            timeout=REQUEST_TIMEOUT_SECONDS, follow_redirects=False
        )
        try:
            for delivery in deliveries:
                endpoint = await session.get(WebhookEndpoint, delivery.endpoint_id)
                if endpoint is None or not endpoint.active:
                    delivery.status = "failed"
                    delivery.last_response_body = "endpoint_removed"
                    processed += 1
                    continue
                try:
                    secret = cipher.decrypt(
                        endpoint.secret_enc, endpoint.id, endpoint.secret_key_version
                    )
                except Exception:
                    delivery.status = "failed"
                    delivery.last_response_body = "secret_unreadable"
                    processed += 1
                    continue
                outcome = await send_delivery(delivery, endpoint, secret, client=http_client)
                await record_outcome(session, delivery, outcome)
                processed += 1
        finally:
            if owned:
                await http_client.aclose()
        await session.commit()

    if processed:
        logger.info("processed %s webhook deliveries (allowed hosts=%s)", processed, settings.webhook_allowed_hosts)
    return processed
