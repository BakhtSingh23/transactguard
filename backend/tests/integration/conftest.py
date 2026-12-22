"""Integration tests against a real PostgreSQL database.

These are the tests the specification asks for. They need a live PostgreSQL
server (docker compose service `db`); when TEST_DATABASE_URL is not reachable
they are reported as skipped with a reason, never as passing.
"""

from __future__ import annotations

import os

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import text

from app.core.config import Settings, get_settings
from app.core.db import Database, set_database
from app.core.rate_limit import PostgresRateLimiter, set_rate_limiter
from app.main import create_app
from app.models import Base
from app.services.audit import AuditSink, set_audit_sink

pytestmark = pytest.mark.integration

TEST_PASSWORD = "correct-horse-battery"


def _test_url() -> str | None:
    url = os.environ.get("TEST_DATABASE_URL")
    if url:
        return url
    base = os.environ.get("DATABASE_URL", "")
    if base.startswith("postgresql"):
        return base
    return None


@pytest.fixture(scope="session")
def database_url() -> str:
    url = _test_url()
    if not url:
        pytest.skip(
            "No PostgreSQL available: set TEST_DATABASE_URL to run the integration suite"
        )
    return url


@pytest.fixture
async def database(database_url):
    database = Database(database_url, pool_size=20, max_overflow=20)
    try:
        async with database.engine.begin() as connection:
            await connection.execute(text("SELECT 1"))
    except Exception as exc:  # pragma: no cover - environment dependent
        await database.dispose()
        pytest.skip(f"PostgreSQL not reachable: {type(exc).__name__}")

    async with database.engine.begin() as connection:
        await connection.run_sync(Base.metadata.drop_all)
        await connection.run_sync(Base.metadata.create_all)
        # The append-only trigger ships in migration 0002; recreate it here so
        # this suite exercises the same protection the deployment has.
        await connection.execute(
            text(
                """
                CREATE OR REPLACE FUNCTION audit_logs_block_mutation() RETURNS trigger AS $$
                BEGIN
                    RAISE EXCEPTION 'audit_logs is append-only (% blocked)', TG_OP
                        USING ERRCODE = 'insufficient_privilege';
                END;
                $$ LANGUAGE plpgsql;
                """
            )
        )
        await connection.execute(
            text(
                """
                CREATE TRIGGER audit_logs_no_update BEFORE UPDATE ON audit_logs
                FOR EACH ROW EXECUTE FUNCTION audit_logs_block_mutation();
                """
            )
        )
        await connection.execute(
            text(
                """
                CREATE TRIGGER audit_logs_no_delete BEFORE DELETE ON audit_logs
                FOR EACH ROW EXECUTE FUNCTION audit_logs_block_mutation();
                """
            )
        )
    set_database(database)
    set_rate_limiter(PostgresRateLimiter(database.engine))
    set_audit_sink(AuditSink(database.session_factory))
    try:
        yield database
    finally:
        await database.dispose()
        set_database(None)
        set_rate_limiter(None)
        set_audit_sink(None)


@pytest.fixture
def app(database):
    base = get_settings()
    settings = Settings(
        APP_MODE="test",
        DATABASE_URL=database.url,
        JWT_SECRET=base.JWT_SECRET,
        ENCRYPTION_KEY=base.ENCRYPTION_KEY,
        CORS_ORIGINS=base.CORS_ORIGINS,
        WEBHOOK_ALLOWED_HOSTS=base.WEBHOOK_ALLOWED_HOSTS,
        SEED_PASSWORD=base.SEED_PASSWORD,
        COOKIE_SECURE=False,
        RATE_LIMIT_LOGIN_PER_MINUTE=1000,
        RATE_LIMIT_REGISTER_PER_MINUTE=1000,
        RATE_LIMIT_PAYMENT_WRITE_PER_MINUTE=1000,
        RATE_LIMIT_GENERAL_PER_MINUTE=5000,
    )
    application = create_app(settings)
    application.state.settings = settings
    return application


@pytest.fixture
async def client(app):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as http_client:
        yield http_client
