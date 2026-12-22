"""Payment business rules: tokenisation, authorisation, capture, void, refund.

Route handlers stay thin; every rule that decides money lives here.
"""

from __future__ import annotations

import re
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import FieldCipher
from app.core.flawstate import get_flaws
from app.core.errors import AppError, NotFoundError
from app.models.base import utcnow
from app.models.payment import Payment, PaymentEvent, PaymentMethod, Refund
from app.services import state_machine as sm
from app.services.webhooks import enqueue_event
from app.services.audit import AuditService
from app.services.test_cards import detect_brand, lookup_test_card, normalise_card_number

MAX_AMOUNT_MINOR = 100_000_000  # 1,000,000.00 in any currency
MIN_AMOUNT_MINOR = 1
CURRENCY_RE = re.compile(r"^[A-Z]{3}$")


@dataclass(frozen=True)
class RequestMeta:
    actor_id: uuid.UUID | None = None
    ip: str | None = None
    request_id: str | None = None


def validate_amount(amount: int) -> int:
    if not isinstance(amount, int) or isinstance(amount, bool):
        raise AppError("invalid_amount", "Amount must be an integer in minor units.", 422)
    if amount < MIN_AMOUNT_MINOR:
        raise AppError("invalid_amount", "Amount must be greater than zero.", 422)
    if amount > MAX_AMOUNT_MINOR:
        raise AppError(
            "invalid_amount",
            f"Amount exceeds the simulated maximum of {MAX_AMOUNT_MINOR} minor units.",
            422,
        )
    return amount


def validate_currency(currency: str) -> str:
    if not isinstance(currency, str) or not CURRENCY_RE.match(currency):
        raise AppError("invalid_currency", "Currency must be a 3-letter ISO 4217 code.", 422)
    return currency


def _clean_text(value: str | None, limit: int, field: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise AppError(f"invalid_{field}", f"{field.capitalize()} must be text.", 422)
    trimmed = value.strip()
    if not trimmed:
        return None
    if len(trimmed) > limit:
        raise AppError(f"invalid_{field}", f"{field.capitalize()} is too long.", 422)
    return trimmed


def _card_expired(exp_month: int, exp_year: int, now: datetime | None = None) -> bool:
    current = now or utcnow()
    return (exp_year, exp_month) < (current.year, current.month)


async def create_payment_method(
    session: AsyncSession,
    *,
    merchant_id: uuid.UUID,
    card_number: str,
    exp_month: int,
    exp_year: int,
    holder: str,
    cipher: FieldCipher,
    meta: RequestMeta,
) -> PaymentMethod:
    card = lookup_test_card(card_number)
    digits = normalise_card_number(card_number)
    if not (1 <= exp_month <= 12):
        raise AppError("invalid_expiry", "Expiry month must be between 1 and 12.", 422)
    if not (2000 <= exp_year <= 2100):
        raise AppError("invalid_expiry", "Expiry year is out of range.", 422)
    if _card_expired(exp_month, exp_year):
        raise AppError("expired_card", "This test card is expired.", 422)
    if not holder or not holder.strip():
        raise AppError("invalid_holder", "Card holder name is required.", 422)

    method_id = uuid.uuid4()
    encrypted = cipher.encrypt(holder.strip(), method_id)
    method = PaymentMethod(
        id=method_id,
        merchant_id=merchant_id,
        token=f"pm_{secrets.token_urlsafe(24)}",
        brand=card.brand or detect_brand(digits),
        last4=digits[-4:],
        exp_month=exp_month,
        exp_year=exp_year,
        holder_enc=encrypted.ciphertext,
        holder_key_version=encrypted.key_version,
    )
    session.add(method)
    await session.flush()

    await AuditService(session).append(
        action="payment_method.created",
        resource_type="payment_method",
        resource_id=method.id,
        actor_id=meta.actor_id,
        ip=meta.ip,
        request_id=meta.request_id,
        metadata={"brand": method.brand, "last4": method.last4},
    )
    return method


async def _load_payment_for_update(
    session: AsyncSession, payment_id: uuid.UUID, merchant_id: uuid.UUID | None
) -> Payment:
    stmt = select(Payment).where(Payment.id == payment_id)
    if merchant_id is not None and not get_flaws().enabled("FLAW_BOLA"):
        stmt = stmt.where(Payment.merchant_id == merchant_id)
    payment = (await session.execute(stmt.with_for_update())).scalar_one_or_none()
    if payment is None:
        # Another merchant's payment is a 404, never a 403.
        raise NotFoundError("Payment not found.")
    return payment


def _record_transition(
    session: AsyncSession,
    payment: Payment,
    from_status: str | None,
    to_status: str,
    meta: RequestMeta,
    metadata: dict | None = None,
) -> PaymentEvent:
    event = PaymentEvent(
        payment_id=payment.id,
        from_status=from_status,
        to_status=to_status,
        actor_id=meta.actor_id,
        metadata_=metadata or {},
    )
    session.add(event)
    return event


async def authorize_payment(
    session: AsyncSession,
    *,
    merchant_id: uuid.UUID,
    method_id: uuid.UUID,
    amount: int,
    currency: str,
    description: str | None,
    meta: RequestMeta,
) -> Payment:
    validate_amount(amount)
    validate_currency(currency)

    method = (
        await session.execute(
            select(PaymentMethod).where(
                PaymentMethod.id == method_id,
                PaymentMethod.merchant_id == merchant_id,
                PaymentMethod.is_active.is_(True),
            )
        )
    ).scalar_one_or_none()
    if method is None:
        raise NotFoundError("Payment method not found.")

    # The outcome comes from the tokenised record, which was written from the
    # test-card table at tokenisation time. A PAN is never reconstructed.
    outcome = _outcome_for_method(method)

    payment = Payment(
        merchant_id=merchant_id,
        method_id=method.id,
        amount=amount,
        currency=currency,
        status=sm.CREATED,
        captured_amount=0,
        refunded_amount=0,
        version=1,
        description=_clean_text(description, 300, "description"),
    )
    session.add(payment)
    await session.flush()

    _record_transition(session, payment, None, sm.CREATED, meta, {"amount": amount})

    if outcome == "authorized":
        target = sm.AUTHORIZED
        payment.failure_code = None
    else:
        target = sm.FAILED
        payment.failure_code = outcome
    sm.ensure_transition(payment.status, target, "authorize")
    previous = payment.status
    payment.status = target
    payment.version += 1
    _record_transition(
        session, payment, previous, target, meta, {"failure_code": payment.failure_code}
    )
    await session.flush()

    await AuditService(session).append(
        action=f"payment.{target}",
        resource_type="payment",
        resource_id=payment.id,
        actor_id=meta.actor_id,
        ip=meta.ip,
        request_id=meta.request_id,
        metadata={"amount": amount, "currency": currency, "status": target},
    )
    # Outbox: written in the same transaction as the payment change.
    await enqueue_event(
        session,
        merchant_id=merchant_id,
        event_type="payment.authorized" if target == sm.AUTHORIZED else "payment.failed",
        payment=payment,
    )
    return payment


def _outcome_for_method(method: PaymentMethod) -> str:
    """Simulated authorisation result.

    The token record carries no card number, so the outcome is derived from the
    last four digits plus the stored brand, which is exactly what the test-card
    table distinguishes on.
    """
    key = f"{method.brand}:{method.last4}"
    outcomes = {
        "visa:4242": "authorized",
        "visa:0002": "declined",
        "visa:9995": "insufficient_funds",
    }
    return outcomes.get(key, "declined")


async def capture_payment(
    session: AsyncSession,
    *,
    payment_id: uuid.UUID,
    merchant_id: uuid.UUID | None,
    meta: RequestMeta,
) -> Payment:
    payment = await _load_payment_for_update(session, payment_id, merchant_id)
    sm.ensure_transition(payment.status, sm.CAPTURED, "capture")
    previous = payment.status
    payment.status = sm.CAPTURED
    payment.captured_amount = payment.amount
    payment.captured_at = utcnow()
    payment.version += 1
    _record_transition(session, payment, previous, sm.CAPTURED, meta, {"amount": payment.amount})
    await session.flush()
    await AuditService(session).append(
        action="payment.captured",
        resource_type="payment",
        resource_id=payment.id,
        actor_id=meta.actor_id,
        ip=meta.ip,
        request_id=meta.request_id,
        metadata={"amount": payment.captured_amount, "currency": payment.currency},
    )
    await enqueue_event(
        session, merchant_id=payment.merchant_id, event_type="payment.captured", payment=payment
    )
    return payment


async def void_payment(
    session: AsyncSession,
    *,
    payment_id: uuid.UUID,
    merchant_id: uuid.UUID | None,
    meta: RequestMeta,
) -> Payment:
    payment = await _load_payment_for_update(session, payment_id, merchant_id)
    sm.ensure_transition(payment.status, sm.VOIDED, "void")
    previous = payment.status
    payment.status = sm.VOIDED
    payment.voided_at = utcnow()
    payment.version += 1
    _record_transition(session, payment, previous, sm.VOIDED, meta, {})
    await session.flush()
    await AuditService(session).append(
        action="payment.voided",
        resource_type="payment",
        resource_id=payment.id,
        actor_id=meta.actor_id,
        ip=meta.ip,
        request_id=meta.request_id,
        metadata={"currency": payment.currency},
    )
    await enqueue_event(
        session, merchant_id=payment.merchant_id, event_type="payment.voided", payment=payment
    )
    return payment


async def refund_payment(
    session: AsyncSession,
    *,
    payment_id: uuid.UUID,
    merchant_id: uuid.UUID | None,
    amount: int | None,
    reason: str | None,
    meta: RequestMeta,
) -> tuple[Payment, Refund]:
    payment = await _load_payment_for_update(session, payment_id, merchant_id)
    if payment.status not in (sm.CAPTURED, sm.PARTIALLY_REFUNDED):
        sm.ensure_transition(payment.status, sm.REFUNDED, "refund")

    refundable = payment.captured_amount - payment.refunded_amount
    requested = payment.amount if amount is None else validate_amount(amount)
    if requested > refundable:
        raise AppError(
            "refund_exceeds_captured",
            f"Refund of {requested} exceeds the refundable amount of {refundable}.",
            422,
        )

    previous = payment.status
    refund = Refund(
        payment_id=payment.id,
        amount=requested,
        reason=_clean_text(reason, 300, "reason"),
        status="succeeded",
        actor_id=meta.actor_id,
    )
    session.add(refund)
    payment.refunded_amount += requested
    payment.status = (
        sm.REFUNDED if payment.refunded_amount >= payment.captured_amount else sm.PARTIALLY_REFUNDED
    )
    sm.ensure_transition(previous, payment.status, "refund")
    payment.version += 1
    await session.flush()

    _record_transition(
        session,
        payment,
        previous,
        payment.status,
        meta,
        {"refund_id": str(refund.id), "amount": requested},
    )
    await session.flush()
    await AuditService(session).append(
        action="payment.refunded",
        resource_type="payment",
        resource_id=payment.id,
        actor_id=meta.actor_id,
        ip=meta.ip,
        request_id=meta.request_id,
        metadata={"amount": requested, "refund_id": str(refund.id), "status": payment.status},
    )
    await enqueue_event(
        session, merchant_id=payment.merchant_id, event_type="payment.refunded", payment=payment
    )
    return payment, refund


async def get_payment(
    session: AsyncSession, payment_id: uuid.UUID, merchant_id: uuid.UUID | None
) -> Payment:
    stmt = select(Payment).where(Payment.id == payment_id)
    if merchant_id is not None and not get_flaws().enabled("FLAW_BOLA"):
        stmt = stmt.where(Payment.merchant_id == merchant_id)
    payment = (await session.execute(stmt)).scalar_one_or_none()
    if payment is None:
        raise NotFoundError("Payment not found.")
    return payment


def decrypt_holder(method: PaymentMethod, cipher: FieldCipher) -> str:
    return cipher.decrypt(method.holder_enc, method.id, method.holder_key_version)
