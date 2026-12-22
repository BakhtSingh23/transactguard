"""Seed data for the lab target: two merchants, four accounts, some payments.

The scanner calls the lab reset route before every scan so each run starts from
the same state. Audit rows are deliberately not deleted: the audit log is
append-only, including here.
"""

from __future__ import annotations

import logging
import uuid

from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.security import hash_password
from app.models.audit import AuditLog
from app.models.idempotency import IdempotencyKey
from app.models.merchant import Merchant
from app.models.payment import Payment, PaymentEvent, PaymentMethod, Refund
from app.models.scan import Evidence, Finding, FindingHistory, Scan
from app.models.token import RefreshToken
from app.models.user import User
from app.models.webhook import WebhookDelivery, WebhookEndpoint
from app.services import payments as payment_service
from app.services.encryption import get_cipher
from app.services.payments import RequestMeta

logger = logging.getLogger("transactguard.lab_seed")

APPROVED = "4242424242424242"

LAB_ACCOUNTS = (
    ("owner-a@lab.test", "merchant_owner", "Lab Merchant A"),
    ("staff-a@lab.test", "merchant_staff", "Lab Merchant A"),
    ("owner-b@lab.test", "merchant_owner", "Lab Merchant B"),
)


async def reset_and_seed(session: AsyncSession) -> dict:
    # Children first. audit_logs is left alone: it cannot be deleted, by design.
    for model in (
        Evidence,
        FindingHistory,
        Finding,
        Scan,
        WebhookDelivery,
        WebhookEndpoint,
        Refund,
        PaymentEvent,
        Payment,
        PaymentMethod,
        IdempotencyKey,
        RefreshToken,
        User,
        Merchant,
    ):
        await session.execute(delete(model))
    await session.flush()

    settings = get_settings()
    password = settings.SEED_PASSWORD
    cipher = get_cipher()

    merchants = {}
    for key, name in (("a", "Lab Merchant A"), ("b", "Lab Merchant B")):
        merchant = Merchant(name=name, status="active")
        session.add(merchant)
        await session.flush()
        merchants[key] = merchant

    users: dict[str, User] = {}
    for email, role, merchant_name in LAB_ACCOUNTS:
        key = "b" if "merchant-b" in email or "owner-b" in email else "a"
        users[email] = User(
            email=email,
            password_hash=hash_password(password),
            role=role,
            merchant_id=merchants[key].id,
            is_active=True,
        )
        session.add(users[email])
    admin = User(
        email="admin@lab.test",
        password_hash=hash_password(password),
        role="admin",
        merchant_id=None,
        is_active=True,
    )
    session.add(admin)
    await session.flush()

    for key, merchant in merchants.items():
        owner = next(u for u in users.values() if u.merchant_id == merchant.id and u.role == "merchant_owner")
        meta = RequestMeta(actor_id=owner.id, ip="127.0.0.1", request_id="lab-seed")
        method = await payment_service.create_payment_method(
            session,
            merchant_id=merchant.id,
            card_number=APPROVED,
            exp_month=12,
            exp_year=2030,
            holder=f"{merchant.name} customer",
            cipher=cipher,
            meta=meta,
        )
        for index, description in enumerate(("alpha order", "beta order")):
            payment = await payment_service.authorize_payment(
                session,
                merchant_id=merchant.id,
                method_id=method.id,
                amount=1000 + index * 500,
                currency="INR",
                description=description,
                meta=meta,
            )
            await payment_service.capture_payment(
                session, payment_id=payment.id, merchant_id=merchant.id, meta=meta
            )

    await session.flush()
    logger.info("lab data reset and seeded")
    return {
        "merchants": len(merchants),
        "users": len(users) + 1,
        "audit_rows_kept": (await session.execute(delete(AuditLog).where(False))).rowcount or 0,
    }
