"""Shared test configuration.

Secrets here are fixed test values generated for this suite; they are not used
by any deployment. Real environments supply their own through .env.
"""

from __future__ import annotations

import base64
import os
import sys
from pathlib import Path

import pytest

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

TEST_ENV = {
    "APP_MODE": "test",
    "JWT_SECRET": "test-only-jwt-secret-0123456789abcdefghijklmnop",
    "ENCRYPTION_KEY": base64.b64encode(bytes(range(32))).decode(),
    "ENCRYPTION_KEY_VERSION": "1",
    "SEED_PASSWORD": "seed-password-for-tests",
    "CORS_ORIGINS": "http://localhost:5173",
    "WEBHOOK_ALLOWED_HOSTS": "merchant_mock,localhost",
    "COOKIE_SECURE": "false",
    # High enough that ordinary test flows are not rate limited; the dedicated
    # rate-limit tests lower these themselves.
    "RATE_LIMIT_LOGIN_PER_MINUTE": "1000",
    "RATE_LIMIT_REGISTER_PER_MINUTE": "1000",
    "RATE_LIMIT_PAYMENT_WRITE_PER_MINUTE": "1000",
    "RATE_LIMIT_GENERAL_PER_MINUTE": "5000",
}

for key, value in TEST_ENV.items():
    os.environ.setdefault(key, value)


@pytest.fixture(scope="session", autouse=True)
def _settings_env():
    from app.core.config import get_settings, reset_settings_cache

    reset_settings_cache()
    yield get_settings()
    reset_settings_cache()


@pytest.fixture
def settings():
    from app.core.config import get_settings

    return get_settings()
