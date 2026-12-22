"""Each lab flaw, switched on, must be observable through the API.

This is the "each switch produces its finding" gate at the flaw level: the
scanner checks are tested separately against these same switches.
"""

from __future__ import annotations

import base64
import uuid

import jwt as pyjwt
import pytest
from httpx import ASGITransport, AsyncClient

from app.core.config import Settings, get_settings
from app.core.db import Database, set_database
from app.core.rate_limit import MemoryRateLimiter, set_rate_limiter
from app.main import create_app
from app.models import Base
from app.services.audit import AuditSink, set_audit_sink
from tests.smoke.conftest import TEST_PASSWORD

APPROVED = "4242424242424242"


def _lab_settings(db_url: str, **flaws) -> Settings:
    base = get_settings()
    values = dict(
        APP_MODE="lab",
        DATABASE_URL=db_url,
        JWT_SECRET=base.JWT_SECRET,
        ENCRYPTION_KEY=base.ENCRYPTION_KEY,
        CORS_ORIGINS="http://localhost:5173",
        WEBHOOK_ALLOWED_HOSTS="merchant_mock,localhost",
        SEED_PASSWORD=base.SEED_PASSWORD,
        MOCK_WEBHOOK_SECRET="lab-mock-secret",
        COOKIE_SECURE=False,
        RATE_LIMIT_LOGIN_PER_MINUTE=2,
        RATE_LIMIT_REGISTER_PER_MINUTE=1000,
        RATE_LIMIT_PAYMENT_WRITE_PER_MINUTE=1000,
        RATE_LIMIT_GENERAL_PER_MINUTE=5000,
    )
    values.update(flaws)
    return Settings(**values)


class Lab:
    def __init__(self, app, client, database):
        self.app = app
        self.client = client
        self.database = database


@pytest.fixture
async def lab(tmp_path, monkeypatch):
    """Factory: build a lab app with the given flaws enabled."""
    created: list[Database] = []

    async def _build(**flaws) -> Lab:
        settings = _lab_settings(f"sqlite+aiosqlite:///{tmp_path / (uuid.uuid4().hex + '.db')}", **flaws)
        database = Database(settings.DATABASE_URL)
        async with database.engine.begin() as connection:
            await connection.run_sync(Base.metadata.create_all)
        created.append(database)
        set_database(database)
        set_rate_limiter(MemoryRateLimiter())
        set_audit_sink(AuditSink(database.session_factory))
        app = create_app(settings)
        transport = ASGITransport(app=app)
        client = AsyncClient(transport=transport, base_url="http://testserver")
        return Lab(app, client, database)

    yield _build

    for database in created:
        await database.dispose()
    set_database(None)
    set_rate_limiter(None)
    set_audit_sink(None)


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def register(client, email="owner@lab.test", merchant_name="Lab A"):
    response = await client.post(
        "/api/v1/auth/register",
        json={"merchant_name": merchant_name, "email": email, "password": TEST_PASSWORD},
    )
    assert response.status_code == 201, response.text
    return response.json()


async def tokenise(client, token):
    response = await client.post(
        "/api/v1/payment-methods",
        headers=auth(token),
        json={
            "card_number": APPROVED,
            "exp_month": 12,
            "exp_year": 2030,
            "holder": "Lab Holder",
        },
    )
    assert response.status_code == 201, response.text
    return response.json()


async def pay(client, token, method_id, key=None, description="lab charge"):
    return await client.post(
        "/api/v1/payments",
        headers={**auth(token), "Idempotency-Key": key or uuid.uuid4().hex},
        json={
            "amount": 1000,
            "currency": "INR",
            "payment_method_id": method_id,
            "description": description,
        },
    )


# ---- API1 BOLA -------------------------------------------------------------


async def test_flaw_bola_exposes_another_merchants_payment(lab):
    environment = await lab(FLAW_BOLA=True)
    a = await register(environment.client, "owner-a@lab.test", "Lab A")
    b = await register(environment.client, "owner-b@lab.test", "Lab B")
    method = await tokenise(environment.client, a["access_token"])
    payment = await pay(environment.client, a["access_token"], method["id"])

    leaked = await environment.client.get(
        f"/api/v1/payments/{payment.json()['id']}", headers=auth(b["access_token"])
    )
    assert leaked.status_code == 200
    assert leaked.json()["amount"] == 1000
    await environment.client.aclose()


# ---- API2 broken authentication -------------------------------------------


async def test_flaw_jwt_accepts_an_unsigned_token(lab):
    environment = await lab(FLAW_JWT=True)
    owner = await register(environment.client)
    me = await environment.client.get("/api/v1/auth/me", headers=auth(owner["access_token"]))
    user_id = me.json()["user"]["id"]

    forged = pyjwt.encode(
        {"sub": user_id, "role": "admin", "merchant_id": None, "exp": 9999999999},
        key="",
        algorithm="none",
    )
    response = await environment.client.get("/api/v1/auth/me", headers=auth(forged))
    assert response.status_code == 200
    assert response.json()["user"]["id"] == user_id
    await environment.client.aclose()


# ---- API3 mass assignment --------------------------------------------------


async def test_flaw_mass_assignment_creates_an_admin(lab):
    environment = await lab(FLAW_MASS_ASSIGN=True)
    response = await environment.client.post(
        "/api/v1/auth/register",
        json={
            "merchant_name": "Evil Co",
            "email": "evil@lab.test",
            "password": TEST_PASSWORD,
            "role": "admin",
        },
    )
    assert response.status_code == 201, response.text
    assert response.json()["user"]["role"] == "admin"
    await environment.client.aclose()


# ---- API3 excessive data exposure -----------------------------------------


async def test_flaw_data_exposure_returns_the_holder_name(lab):
    environment = await lab(FLAW_DATA_EXPOSURE=True)
    owner = await register(environment.client)
    method = await tokenise(environment.client, owner["access_token"])
    assert method["holder"] == "Lab Holder"
    assert "holder_key_version" in method
    await environment.client.aclose()


# ---- API4 missing rate limit ----------------------------------------------


async def test_flaw_no_rate_limit_lets_login_be_hammered(lab):
    environment = await lab(FLAW_NO_RATE_LIMIT=True)
    await register(environment.client, "rate@lab.test")
    statuses = []
    for _ in range(8):
        response = await environment.client.post(
            "/api/v1/auth/login", json={"email": "rate@lab.test", "password": "wrong-password-1"}
        )
        statuses.append(response.status_code)
    assert 429 not in statuses
    await environment.client.aclose()


# ---- API5 broken function level authorisation -----------------------------


async def test_flaw_bfla_lets_staff_read_users(lab):
    environment = await lab(FLAW_BFLA=True)
    owner = await register(environment.client)
    await environment.client.post(
        "/api/v1/users",
        headers=auth(owner["access_token"]),
        json={"email": "staff@lab.test", "password": TEST_PASSWORD, "role": "merchant_staff"},
    )
    staff = await environment.client.post(
        "/api/v1/auth/login", json={"email": "staff@lab.test", "password": TEST_PASSWORD}
    )
    response = await environment.client.get(
        "/api/v1/users", headers=auth(staff.json()["access_token"])
    )
    assert response.status_code == 200
    assert response.json()["data"]
    await environment.client.aclose()


# ---- API6 refund replay ----------------------------------------------------


async def test_flaw_no_idempotency_duplicates_a_refund(lab):
    environment = await lab(FLAW_NO_IDEMPOTENCY=True)
    owner = await register(environment.client)
    method = await tokenise(environment.client, owner["access_token"])
    payment = await pay(environment.client, owner["access_token"], method["id"], key="same")
    payment_id = payment.json()["id"]
    await environment.client.post(
        f"/api/v1/payments/{payment_id}/capture",
        headers={**auth(owner["access_token"]), "Idempotency-Key": "cap"},
    )

    first = await environment.client.post(
        f"/api/v1/payments/{payment_id}/refunds",
        headers={**auth(owner["access_token"]), "Idempotency-Key": "replay-key"},
        json={"amount": 100},
    )
    second = await environment.client.post(
        f"/api/v1/payments/{payment_id}/refunds",
        headers={**auth(owner["access_token"]), "Idempotency-Key": "replay-key"},
        json={"amount": 100},
    )
    assert first.status_code == 201 and second.status_code == 201
    assert first.json()["refund"]["id"] != second.json()["refund"]["id"]
    assert second.json()["refunded_amount"] == 200
    await environment.client.aclose()


# ---- API7 SSRF -------------------------------------------------------------


async def test_flaw_ssrf_accepts_an_internal_webhook_url(lab):
    environment = await lab(FLAW_SSRF=True)
    owner = await register(environment.client)
    response = await environment.client.post(
        "/api/v1/webhook-endpoints",
        headers=auth(owner["access_token"]),
        json={"url": "http://169.254.169.254/latest/meta-data", "events": ["payment.captured"]},
    )
    assert response.status_code == 201
    await environment.client.aclose()


# ---- API8 SQL injection ----------------------------------------------------


async def test_flaw_sqli_makes_the_search_boolean_injectable(lab):
    environment = await lab(FLAW_SQLI=True)
    owner = await register(environment.client)
    method = await tokenise(environment.client, owner["access_token"])
    await pay(environment.client, owner["access_token"], method["id"], description="alpha")
    await pay(environment.client, owner["access_token"], method["id"], description="beta")

    normal = await environment.client.get(
        "/api/v1/payments/search?q=alpha", headers=auth(owner["access_token"])
    )
    assert len(normal.json()["results"]) == 1

    injected = await environment.client.get(
        "/api/v1/payments/search", params={"q": "' OR '1'='1"}, headers=auth(owner["access_token"])
    )
    assert injected.status_code == 200
    assert len(injected.json()["results"]) == 2
    await environment.client.aclose()


# ---- API8 misconfiguration -------------------------------------------------


async def test_flaw_misconfig_drops_headers_and_opens_cors(lab):
    environment = await lab(FLAW_MISCONFIG=True)
    response = await environment.client.get("/health", headers={"Origin": "https://evil.test"})
    assert "X-Frame-Options" not in response.headers
    assert "X-Content-Type-Options" not in response.headers
    assert response.headers.get("access-control-allow-origin") == "*"
    await environment.client.aclose()


# ---- API9 undocumented debug route ----------------------------------------


async def test_flaw_debug_route_exposes_configuration(lab):
    environment = await lab(FLAW_DEBUG_ROUTE=True)
    response = await environment.client.get("/api/v1/debug/config")
    assert response.status_code == 200
    body = response.json()
    assert "FLAW_DEBUG_ROUTE" in body["flaws"]
    assert body["app_mode"] == "lab"
    await environment.client.aclose()


# ---- API10 unsigned webhook ------------------------------------------------


async def test_flaw_unsigned_webhook_is_accepted(lab):
    environment = await lab(FLAW_WEBHOOK_UNSIGNED=True)
    response = await environment.client.post(
        "/lab/webhooks/receive",
        json={"id": "evt_forged", "type": "payment.captured"},
    )
    assert response.status_code == 200
    assert response.json() == {"ok": True, "verified": False}
    await environment.client.aclose()


# ---- the clean lab ---------------------------------------------------------


async def test_clean_lab_blocks_every_probe(lab):
    environment = await lab()
    client = environment.client
    a = await register(client, "clean-a@lab.test", "Clean A")
    b = await register(client, "clean-b@lab.test", "Clean B")
    method = await tokenise(client, a["access_token"])
    assert "holder" not in method

    payment = await pay(client, a["access_token"], method["id"])
    stolen = await client.get(
        f"/api/v1/payments/{payment.json()['id']}", headers=auth(b["access_token"])
    )
    assert stolen.status_code == 404

    me = await client.get("/api/v1/auth/me", headers=auth(a["access_token"]))
    forged = pyjwt.encode(
        {"sub": me.json()["user"]["id"], "role": "admin", "exp": 9999999999},
        key="",
        algorithm="none",
    )
    assert (await client.get("/api/v1/auth/me", headers=auth(forged))).status_code == 401

    mass = await client.post(
        "/api/v1/auth/register",
        json={
            "merchant_name": "Evil",
            "email": "evil@clean.test",
            "password": TEST_PASSWORD,
            "role": "admin",
        },
    )
    assert mass.status_code == 422

    internal = await client.post(
        "/api/v1/webhook-endpoints",
        headers=auth(a["access_token"]),
        json={"url": "http://169.254.169.254/x", "events": ["payment.captured"]},
    )
    assert internal.status_code == 422

    unsigned = await client.post("/lab/webhooks/receive", json={"id": "x"})
    assert unsigned.status_code == 400

    assert (await client.get("/api/v1/debug/config")).status_code == 404

    replay_first = await client.post(
        f"/api/v1/payments/{payment.json()['id']}/capture",
        headers={**auth(a["access_token"]), "Idempotency-Key": "clean-cap"},
    )
    replay_second = await client.post(
        f"/api/v1/payments/{payment.json()['id']}/capture",
        headers={**auth(a["access_token"]), "Idempotency-Key": "clean-cap"},
    )
    assert replay_first.status_code == replay_second.status_code == 200
    assert replay_first.json() == replay_second.json()

    headers = await client.get("/health")
    assert headers.headers["X-Frame-Options"] == "DENY"
    await client.aclose()
