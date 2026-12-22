"""Identity, session and permission behaviour, exercised through the HTTP API."""

from __future__ import annotations

import uuid

import pytest
from httpx import ASGITransport, AsyncClient

from tests.smoke.conftest import TEST_PASSWORD, auth, database_session, login, register


async def test_health_is_public(client):
    response = await client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


async def test_ready_checks_database(client):
    response = await client.get("/ready")
    assert response.status_code == 200
    assert response.json()["checks"]["database"] == "ok"


async def test_register_creates_merchant_owner_and_sets_cookie(client):
    response = await client.post(
        "/api/v1/auth/register",
        json={
            "merchant_name": "Cookie Co",
            "email": "cookie@test.test",
            "password": TEST_PASSWORD,
        },
    )
    assert response.status_code == 201
    payload = response.json()
    assert payload["user"]["role"] == "merchant_owner"
    assert payload["user"]["merchant_id"] is not None
    assert payload["token_type"] == "bearer"
    assert payload["expires_in"] == 900

    cookie = response.headers.get("set-cookie", "")
    assert "tg_refresh=" in cookie
    assert "HttpOnly" in cookie
    assert "samesite=strict" in cookie.lower()
    assert "path=/api/v1/auth" in cookie.lower()


async def test_register_ignores_client_supplied_role(client):
    """extra='forbid' means a mass-assignment attempt is rejected outright."""
    response = await client.post(
        "/api/v1/auth/register",
        json={
            "merchant_name": "Evil Co",
            "email": "evil@test.test",
            "password": TEST_PASSWORD,
            "role": "admin",
        },
    )
    assert response.status_code == 422
    body = response.json()
    assert body["error"]["code"] == "validation_error"


async def test_register_rejects_short_password(client):
    response = await client.post(
        "/api/v1/auth/register",
        json={"merchant_name": "Short Co", "email": "short@test.test", "password": "short"},
    )
    assert response.status_code == 422


async def test_duplicate_email_is_rejected(client):
    await register(client, email="dup@test.test")
    response = await client.post(
        "/api/v1/auth/register",
        json={"merchant_name": "Other", "email": "dup@test.test", "password": TEST_PASSWORD},
    )
    assert response.status_code == 409
    assert response.json()["error"]["code"] == "email_taken"


async def test_login_and_me(client):
    await register(client, email="me@test.test")
    payload = await login(client, "me@test.test")
    response = await client.get("/api/v1/auth/me", headers=auth(payload["access_token"]))
    assert response.status_code == 200
    body = response.json()
    assert body["user"]["email"] == "me@test.test"
    assert "payments:refund" in body["permissions"]


async def test_login_never_reveals_whether_email_exists(client):
    await register(client, email="known@test.test")
    wrong_password = await client.post(
        "/api/v1/auth/login", json={"email": "known@test.test", "password": "wrong-password-1"}
    )
    unknown_email = await client.post(
        "/api/v1/auth/login", json={"email": "nobody@test.test", "password": "wrong-password-1"}
    )
    assert wrong_password.status_code == unknown_email.status_code == 401
    assert wrong_password.json()["error"]["code"] == unknown_email.json()["error"]["code"]
    assert wrong_password.json()["error"]["message"] == unknown_email.json()["error"]["message"]


async def test_account_locks_after_five_failures_and_recovers(client, app):
    await register(client, email="lock@test.test")
    for _ in range(5):
        response = await client.post(
            "/api/v1/auth/login", json={"email": "lock@test.test", "password": "wrong-password-1"}
        )
        assert response.status_code == 401
    # Correct password now fails too, and says nothing about the lock.
    locked = await client.post(
        "/api/v1/auth/login", json={"email": "lock@test.test", "password": TEST_PASSWORD}
    )
    assert locked.status_code == 401
    assert locked.json()["error"]["code"] == "invalid_credentials"

    from sqlalchemy import select

    from app.models.user import User

    async with database_session(app) as session:
        user = (
            await session.execute(select(User).where(User.email == "lock@test.test"))
        ).scalar_one()
        assert user.locked_until is not None


async def test_refresh_rotates_and_reuse_kills_the_family(client):
    await register(client, email="rotate@test.test")
    first_refresh = client.cookies.get("tg_refresh")
    assert first_refresh

    refreshed = await client.post("/api/v1/auth/refresh")
    assert refreshed.status_code == 200
    second_refresh = client.cookies.get("tg_refresh")
    assert second_refresh and second_refresh != first_refresh

    # Replay the first token: this is theft, so the whole family is revoked.
    replay = await client.post(
        "/api/v1/auth/refresh", cookies={"tg_refresh": first_refresh}
    )
    assert replay.status_code == 401
    assert replay.json()["error"]["code"] == "refresh_token_reused"

    after = await client.post("/api/v1/auth/refresh", cookies={"tg_refresh": second_refresh})
    assert after.status_code == 401


async def test_logout_revokes_the_session(client):
    await register(client, email="logout@test.test")
    refresh_cookie = client.cookies.get("tg_refresh")
    response = await client.post("/api/v1/auth/logout")
    assert response.status_code == 204
    replay = await client.post("/api/v1/auth/refresh", cookies={"tg_refresh": refresh_cookie})
    assert replay.status_code == 401


async def test_missing_and_malformed_tokens_are_rejected(client):
    assert (await client.get("/api/v1/auth/me")).status_code == 401
    bad = await client.get("/api/v1/auth/me", headers={"Authorization": "Bearer not-a-token"})
    assert bad.status_code == 401
    assert bad.json()["error"]["code"] == "invalid_token"
    scheme = await client.get("/api/v1/auth/me", headers={"Authorization": "Token abc"})
    assert scheme.status_code == 401


async def test_tampered_token_is_rejected(client):
    payload = await register(client, email="tamper@test.test")
    token = payload["access_token"]
    header, body, signature = token.split(".")
    forged = f"{header}.{body}.{'A' * len(signature)}"
    response = await client.get("/api/v1/auth/me", headers=auth(forged))
    assert response.status_code == 401


async def test_merchant_staff_cannot_refund(client, app):
    owner = await register(client, email="owner@staff.test", merchant_name="Staff Test Co")
    merchant_id = owner["user"]["merchant_id"]
    created = await client.post(
        "/api/v1/users",
        headers=auth(owner["access_token"]),
        json={
            "email": "staff@staff.test",
            "password": TEST_PASSWORD,
            "role": "merchant_staff",
            "merchant_id": merchant_id,
        },
    )
    assert created.status_code == 201
    staff = await login(client, "staff@staff.test")
    payment_method = await client.post(
        "/api/v1/payment-methods",
        headers=auth(staff["access_token"]),
        json={
            "card_number": "4242424242424242",
            "exp_month": 12,
            "exp_year": 2030,
            "holder": "Staff Person",
        },
    )
    assert payment_method.status_code == 201
    payment = await client.post(
        "/api/v1/payments",
        headers={**auth(staff["access_token"]), "Idempotency-Key": "staff-1"},
        json={
            "amount": 1000,
            "currency": "INR",
            "payment_method_id": payment_method.json()["id"],
        },
    )
    assert payment.status_code == 201
    capture = await client.post(
        f"/api/v1/payments/{payment.json()['id']}/capture",
        headers={**auth(staff["access_token"]), "Idempotency-Key": "staff-2"},
    )
    assert capture.status_code == 200
    refund = await client.post(
        f"/api/v1/payments/{payment.json()['id']}/refunds",
        headers={**auth(staff["access_token"]), "Idempotency-Key": "staff-3"},
        json={},
    )
    assert refund.status_code == 403
    assert refund.json()["error"]["code"] == "forbidden"


async def test_platform_roles_cannot_touch_payments(client, make_platform_user):
    token = await make_platform_user("admin@platform.test", "admin")
    response = await client.get("/api/v1/payments", headers=auth(token))
    assert response.status_code == 200  # admins may read
    denied = await client.post(
        "/api/v1/payment-methods",
        headers=auth(token),
        json={
            "card_number": "4242424242424242",
            "exp_month": 12,
            "exp_year": 2030,
            "holder": "Admin Person",
        },
    )
    assert denied.status_code == 403


async def test_auditor_reads_audit_but_cannot_write_users(client, make_platform_user):
    token = await make_platform_user("auditor@platform.test", "auditor")
    listing = await client.get("/api/v1/audit-logs", headers=auth(token))
    assert listing.status_code == 200
    assert listing.json()["data"]
    denied = await client.post(
        "/api/v1/users",
        headers=auth(token),
        json={"email": "x@platform.test", "password": TEST_PASSWORD, "role": "analyst"},
    )
    assert denied.status_code == 403


async def test_cross_merchant_user_is_404_not_403(client, make_platform_user):
    a = await register(client, email="owner@a.test", merchant_name="A Co")
    b = await register(client, email="owner@b.test", merchant_name="B Co")

    created = await client.post(
        "/api/v1/users",
        headers=auth(a["access_token"]),
        json={"email": "a-staff@a.test", "password": TEST_PASSWORD, "role": "merchant_staff"},
    )
    assert created.status_code == 201
    target_id = created.json()["id"]

    response = await client.patch(
        f"/api/v1/users/{target_id}",
        headers=auth(b["access_token"]),
        json={"is_active": False},
    )
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "not_found"


async def test_owner_cannot_mint_platform_roles(client):
    owner = await register(client, email="owner@mint.test")
    response = await client.post(
        "/api/v1/users",
        headers=auth(owner["access_token"]),
        json={"email": "sneaky@mint.test", "password": TEST_PASSWORD, "role": "admin"},
    )
    assert response.status_code == 403


async def test_last_owner_cannot_be_deactivated(client):
    owner = await register(client, email="sole@owner.test")
    response = await client.patch(
        f"/api/v1/users/{owner['user']['id']}",
        headers=auth(owner["access_token"]),
        json={"is_active": False},
    )
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "self_lockout"


async def test_permission_denials_are_audited(client, app):
    from sqlalchemy import select

    from app.models.audit import AuditLog

    owner = await register(client, email="audit-denial@test.test")
    created = await client.post(
        "/api/v1/users",
        headers=auth(owner["access_token"]),
        json={"email": "denied@test.test", "password": TEST_PASSWORD, "role": "merchant_staff"},
    )
    staff = await login(client, "denied@test.test")
    await client.post(
        "/api/v1/users",
        headers=auth(staff["access_token"]),
        json={"email": "x@test.test", "password": TEST_PASSWORD, "role": "merchant_staff"},
    )
    async with database_session(app) as session:
        rows = (
            await session.execute(
                select(AuditLog).where(AuditLog.action == "auth.permission_denied")
            )
        ).scalars().all()
    assert rows, "a denied permission must leave an audit trail"
    assert rows[0].metadata_["permission"] == "users:write"


async def test_audit_chain_verifies_and_detects_a_forced_edit(client, app, make_platform_user):
    from sqlalchemy import update

    from app.models.audit import AuditLog

    await register(client, email="chain@test.test")
    token = await make_platform_user("auditor@chain.test", "auditor")

    verified = await client.get("/api/v1/audit-logs/verify", headers=auth(token))
    assert verified.status_code == 200
    body = verified.json()
    assert body["ok"] is True
    assert body["checked"] > 0
    assert body["first_broken_seq"] is None

    # Edit a row behind the application's back. PostgreSQL blocks this with a
    # trigger; the harness has no trigger, so verification must catch it.
    async with database_session(app) as session:
        await session.execute(
            update(AuditLog)
            .where(AuditLog.seq == 2)
            .values(action="tampered.action")
        )
        await session.commit()

    broken = await client.get("/api/v1/audit-logs/verify", headers=auth(token))
    assert broken.status_code == 200
    result = broken.json()
    assert result["ok"] is False
    assert result["first_broken_seq"] == 2
    assert result["reason"] == "hash_mismatch"
