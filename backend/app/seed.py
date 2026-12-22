"""Demo data loader: `make seed`.

Everything here goes through the real services, so the seeded rows have real
audit entries, real payment events and real encrypted fields. Running it twice
is safe: it does nothing if the demo users already exist.
"""

from __future__ import annotations

import asyncio
import logging
import uuid

from sqlalchemy import select

from app.core.config import ConfigError, get_settings
from app.core.db import get_database
from app.core.redaction import install_redaction
from app.core.security import hash_password
from app.models.merchant import Merchant
from app.models.webhook import WEBHOOK_EVENTS, WebhookEndpoint
from app.models.user import User
from app.services import payments as payment_service
from app.services.encryption import get_cipher
from app.services.payments import RequestMeta

logger = logging.getLogger("transactguard.seed")

APPROVED = "4242424242424242"
DECLINED = "4000000000000002"

DEMO = [
    {
        "merchant": "Northwind Traders",
        "owner": "northwind@demo.test",
        "staff": "staff@northwind.test",
        "payments": [
            ("captured", 249900, "Annual plan"),
            ("partially_refunded", 120000, "Hardware bundle"),
            ("authorized", 45000, "Consulting hour"),
            ("failed", 99900, "Declined attempt"),
        ],
    },
    {
        "merchant": "Lumen Studio",
        "owner": "lumen@demo.test",
        "staff": None,
        "payments": [
            ("captured", 75000, "Design retainer"),
            ("voided", 15000, "Cancelled order"),
        ],
    },
]

PLATFORM_USERS = [
    ("admin@transactguard.test", "admin"),
    ("analyst@transactguard.test", "analyst"),
    ("auditor@transactguard.test", "auditor"),
]


async def _ensure_user(session, *, email: str, role: str, merchant_id, password: str) -> User:
    existing = (await session.execute(select(User).where(User.email == email))).scalar_one_or_none()
    if existing is not None:
        return existing
    user = User(
        email=email,
        password_hash=hash_password(password),
        role=role,
        merchant_id=merchant_id,
        is_active=True,
    )
    session.add(user)
    await session.flush()
    return user


async def seed() -> None:
    settings = get_settings()
    if not settings.SEED_PASSWORD:
        raise SystemExit("SEED_PASSWORD is not set; refusing to create demo users.")
    password = settings.SEED_PASSWORD
    database = get_database()
    cipher = get_cipher()

    async with database.session_factory() as session:
        for email, role in PLATFORM_USERS:
            await _ensure_user(session, email=email, role=role, merchant_id=None, password=password)

        for entry in DEMO:
            owner = (
                await session.execute(select(User).where(User.email == entry["owner"]))
            ).scalar_one_or_none()
            if owner is not None:
                logger.info("skipping %s, already seeded", entry["merchant"])
                continue

            merchant = Merchant(name=entry["merchant"], status="active")
            session.add(merchant)
            await session.flush()

            owner = await _ensure_user(
                session,
                email=entry["owner"],
                role="merchant_owner",
                merchant_id=merchant.id,
                password=password,
            )
            if entry["staff"]:
                await _ensure_user(
                    session,
                    email=entry["staff"],
                    role="merchant_staff",
                    merchant_id=merchant.id,
                    password=password,
                )

            if settings.MOCK_WEBHOOK_SECRET:
                endpoint_id = uuid.uuid4()
                slug = entry["merchant"].lower().replace(" ", "-")
                sealed = cipher.encrypt(settings.MOCK_WEBHOOK_SECRET, endpoint_id)
                session.add(
                    WebhookEndpoint(
                        id=endpoint_id,
                        merchant_id=merchant.id,
                        url=f"http://merchant_mock:9000/webhooks/{slug}",
                        secret_enc=sealed.ciphertext,
                        secret_key_version=sealed.key_version,
                        events=list(WEBHOOK_EVENTS),
                        active=True,
                        description="merchant_mock demo receiver",
                    )
                )
                await session.flush()

            meta = RequestMeta(actor_id=owner.id, ip="127.0.0.1", request_id="seed")
            method = await payment_service.create_payment_method(
                session,
                merchant_id=merchant.id,
                card_number=APPROVED,
                exp_month=12,
                exp_year=2030,
                holder=f"{entry['merchant']} Customer",
                cipher=cipher,
                meta=meta,
            )

            for target_status, amount, description in entry["payments"]:
                number = DECLINED if target_status == "failed" else APPROVED
                card_method = method
                if number != APPROVED:
                    card_method = await payment_service.create_payment_method(
                        session,
                        merchant_id=merchant.id,
                        card_number=number,
                        exp_month=12,
                        exp_year=2030,
                        holder="Declined Tester",
                        cipher=cipher,
                        meta=meta,
                    )
                payment = await payment_service.authorize_payment(
                    session,
                    merchant_id=merchant.id,
                    method_id=card_method.id,
                    amount=amount,
                    currency="INR",
                    description=description,
                    meta=meta,
                )
                if target_status == "captured":
                    await payment_service.capture_payment(
                        session, payment_id=payment.id, merchant_id=merchant.id, meta=meta
                    )
                elif target_status == "partially_refunded":
                    await payment_service.capture_payment(
                        session, payment_id=payment.id, merchant_id=merchant.id, meta=meta
                    )
                    await payment_service.refund_payment(
                        session,
                        payment_id=payment.id,
                        merchant_id=merchant.id,
                        amount=amount // 3,
                        reason="Partial return",
                        meta=meta,
                    )
                elif target_status == "voided":
                    await payment_service.void_payment(
                        session, payment_id=payment.id, merchant_id=merchant.id, meta=meta
                    )

        await session.commit()

    logger.info("seed complete")
    print("Demo accounts (password from SEED_PASSWORD):")
    for email, role in PLATFORM_USERS:
        print(f"  {email:34s} {role}")
    for entry in DEMO:
        print(f"  {entry['owner']:34s} merchant_owner  ({entry['merchant']})")
        if entry["staff"]:
            print(f"  {entry['staff']:34s} merchant_staff  ({entry['merchant']})")


def main() -> None:
    try:
        settings = get_settings()
    except ConfigError as exc:
        raise SystemExit(str(exc)) from exc
    install_redaction(settings.LOG_LEVEL)
    asyncio.run(seed())


if __name__ == "__main__":
    main()
