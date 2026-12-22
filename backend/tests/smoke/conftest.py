"""API smoke harness.

Runs the real application (real routes, real services, real SQLAlchemy models)
against SQLite instead of PostgreSQL. This exists because this build machine has
no database server. It is NOT the specified test suite: `make test` runs the
PostgreSQL suite in tests/integration. What this harness proves is that routing,
serialisation, permissions, idempotency, state transitions, encryption and the
audit chain actually work end to end.
"""

from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient

from app.core.config import Settings, get_settings, reset_settings_cache
from app.core.db import Database, set_database
from app.core.rate_limit import MemoryRateLimiter, set_rate_limiter
from app.main import create_app
from app.models import Base
from app.services.audit import AuditSink, set_audit_sink

pytestmark = pytest.mark.smoke

TEST_PASSWORD = "correct-horse-battery"
SEED_ENV = {
    "JWT_SECRET": "test-only-jwt-secret-0123456789abcdefghijklmnop",
    "ENCRYPTION_KEY": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
}


def _settings_for(db_url: str) -> Settings:
    base = get_settings()
    return Settings(
        APP_MODE="test",
        DATABASE_URL=db_url,
        JWT_SECRET=base.JWT_SECRET,
        ENCRYPTION_KEY=base.ENCRYPTION_KEY,
        ENCRYPTION_KEY_VERSION=base.ENCRYPTION_KEY_VERSION,
        CORS_ORIGINS=base.CORS_ORIGINS,
        WEBHOOK_ALLOWED_HOSTS=base.WEBHOOK_ALLOWED_HOSTS,
        SEED_PASSWORD=base.SEED_PASSWORD,
        COOKIE_SECURE=False,
        RATE_LIMIT_LOGIN_PER_MINUTE=base.RATE_LIMIT_LOGIN_PER_MINUTE,
        RATE_LIMIT_REGISTER_PER_MINUTE=base.RATE_LIMIT_REGISTER_PER_MINUTE,
        RATE_LIMIT_PAYMENT_WRITE_PER_MINUTE=base.RATE_LIMIT_PAYMENT_WRITE_PER_MINUTE,
        RATE_LIMIT_GENERAL_PER_MINUTE=base.RATE_LIMIT_GENERAL_PER_MINUTE,
        LOGIN_MAX_FAILURES=base.LOGIN_MAX_FAILURES,
        LOGIN_LOCKOUT_SECONDS=base.LOGIN_LOCKOUT_SECONDS,
    )


@pytest.fixture
async def app(tmp_path):
    settings = _settings_for(f"sqlite+aiosqlite:///{tmp_path / 'smoke.db'}")
    database = Database(settings.DATABASE_URL)
    async with database.engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    set_database(database)
    set_rate_limiter(MemoryRateLimiter())
    set_audit_sink(AuditSink(database.session_factory))
    application = create_app(settings)
    application.state.settings = settings
    try:
        yield application
    finally:
        await database.dispose()
        set_database(None)
        set_rate_limiter(None)
        set_audit_sink(None)


@pytest.fixture
async def client(app):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as http_client:
        yield http_client


@pytest.fixture
def database(app):
    from app.core.db import get_database

    return get_database()


# ---- helpers ---------------------------------------------------------------


async def register(
    client: AsyncClient,
    *,
    email: str = "owner@merchant-a.test",
    merchant_name: str = "Merchant A",
    password: str = TEST_PASSWORD,
) -> dict:
    response = await client.post(
        "/api/v1/auth/register",
        json={"merchant_name": merchant_name, "email": email, "password": password},
    )
    assert response.status_code == 201, response.text
    return response.json()


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


async def login(client: AsyncClient, email: str, password: str = TEST_PASSWORD) -> dict:
    response = await client.post(
        "/api/v1/auth/login", json={"email": email, "password": password}
    )
    assert response.status_code == 200, response.text
    return response.json()


@pytest.fixture
def make_platform_user(app, client):
    async def _make(email: str, role: str) -> str:
        from app.core.security import hash_password
        from app.models.user import User

        async with database_session(app) as session:
            session.add(
                User(
                    email=email,
                    password_hash=hash_password(TEST_PASSWORD),
                    role=role,
                    merchant_id=None,
                    is_active=True,
                )
            )
            await session.commit()
        payload = await login(client, email)
        return payload["access_token"]

    return _make


def database_session(app):
    from app.core.db import get_database

    return get_database().session_factory()
