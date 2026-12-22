from __future__ import annotations

import base64

import pytest
from pydantic import ValidationError

from app.core.config import Settings, _entropy_is_weak


def _base(**overrides):
    values = {
        "JWT_SECRET": "a" * 40 + "bcdefgh",
        "ENCRYPTION_KEY": base64.b64encode(b"k" * 32).decode(),
    }
    values.update(overrides)
    return values


def test_valid_config_loads():
    settings = Settings(**_base())
    assert settings.JWT_ALGORITHM == "HS256"
    assert settings.cookie_secure is False


def test_missing_jwt_secret_is_rejected():
    with pytest.raises(ValidationError) as exc:
        Settings(**{**_base(), "JWT_SECRET": ""})
    assert "JWT_SECRET is required" in str(exc.value)


def test_short_jwt_secret_is_rejected():
    with pytest.raises(ValidationError) as exc:
        Settings(**{**_base(), "JWT_SECRET": "short-secret"})
    assert "at least 32 bytes" in str(exc.value)


def test_placeholder_jwt_secret_is_rejected():
    with pytest.raises(ValidationError) as exc:
        Settings(**{**_base(), "JWT_SECRET": "changeme" * 8})
    assert "placeholder" in str(exc.value).lower() or "entropy" in str(exc.value).lower()


def test_repeated_character_secret_is_rejected():
    with pytest.raises(ValidationError):
        Settings(**{**_base(), "JWT_SECRET": "a" * 64})


def test_encryption_key_must_be_32_bytes():
    with pytest.raises(ValidationError) as exc:
        Settings(**{**_base(), "ENCRYPTION_KEY": base64.b64encode(b"short").decode()})
    assert "32 bytes" in str(exc.value)


def test_encryption_key_must_be_base64():
    with pytest.raises(ValidationError):
        Settings(**{**_base(), "ENCRYPTION_KEY": "not base64 !!!"})


def test_algorithm_is_pinned():
    with pytest.raises(ValidationError):
        Settings(**_base(JWT_ALGORITHM="none"))


def test_production_refuses_insecure_cookie():
    with pytest.raises(ValidationError) as exc:
        Settings(**_base(APP_MODE="production", COOKIE_SECURE=False))
    assert "COOKIE_SECURE" in str(exc.value)


def test_cookie_secure_defaults_by_mode():
    assert Settings(**_base(APP_MODE="production", COOKIE_SECURE=None)).cookie_secure is True
    assert Settings(**_base(APP_MODE="development", COOKIE_SECURE=None)).cookie_secure is False


def test_cors_and_host_lists_parse():
    settings = Settings(**_base(CORS_ORIGINS="http://a.test, http://b.test", WEBHOOK_ALLOWED_HOSTS="A,B"))
    assert settings.cors_origins == ["http://a.test", "http://b.test"]
    assert settings.webhook_allowed_hosts == ["a", "b"]


def test_keyring_includes_current_version():
    keyring = Settings(**_base(ENCRYPTION_KEY_VERSION=3)).encryption_keyring()
    assert set(keyring) == {3}
    assert len(keyring[3]) == 32


def test_entropy_helper():
    assert _entropy_is_weak("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    assert _entropy_is_weak("abababababababababababababababab")
    assert not _entropy_is_weak("Q2xhc3NpYy1zdHJvbmctc2VjcmV0LXZhbHVlLTEyMw")
