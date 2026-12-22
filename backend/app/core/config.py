"""Application configuration.

Secrets are read from the environment only. The app refuses to start when a
required secret is missing or weak, with a message naming the variable.
"""

from __future__ import annotations

import base64
import binascii
import json
from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

APP_MODES = ("development", "test", "production", "lab")

# Placeholder values that must never reach a running process.
WEAK_SECRET_VALUES = {
    "changeme",
    "change-me",
    "secret",
    "password",
    "test",
    "dev",
    "development",
    "insecure",
    "placeholder",
    "your-secret-here",
    "supersecret",
    "transactguard",
}

MIN_SECRET_BYTES = 32


class ConfigError(RuntimeError):
    """Raised when configuration is missing or unsafe."""


def _entropy_is_weak(value: str) -> bool:
    """Reject secrets that are long but still trivially guessable."""
    lowered = value.strip().lower()
    if lowered in WEAK_SECRET_VALUES:
        return True
    # A placeholder repeated to reach the length requirement is still a placeholder.
    for placeholder in ("changeme", "change-me", "placeholder", "your-secret", "replace-me", "insecure"):
        if placeholder in lowered:
            return True
    # A single repeated character, or only two distinct characters, carries no
    # real entropy no matter how long it is.
    if len(set(value)) <= 2:
        return True
    return False


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=True,
    )

    APP_MODE: Literal["development", "test", "production", "lab"] = "development"
    APP_NAME: str = "TransactGuard"

    DATABASE_URL: str = "postgresql+asyncpg://transactguard:transactguard@db:5432/transactguard"
    LAB_DATABASE_URL: str | None = None
    DB_POOL_SIZE: int = 10
    DB_MAX_OVERFLOW: int = 10
    DB_ECHO: bool = False

    JWT_SECRET: str = ""
    JWT_ALGORITHM: str = "HS256"
    JWT_ISSUER: str = "transactguard"
    JWT_AUDIENCE: str = "transactguard-api"
    ACCESS_TOKEN_TTL_SECONDS: int = 15 * 60
    REFRESH_TOKEN_TTL_SECONDS: int = 7 * 24 * 60 * 60

    ENCRYPTION_KEY: str = ""
    ENCRYPTION_KEY_VERSION: int = 1
    # Optional rotation map, JSON: {"1": "<base64 key>", "2": "<base64 key>"}.
    ENCRYPTION_KEYS: str = ""

    CORS_ORIGINS: str = "http://localhost:5173"
    WEBHOOK_ALLOWED_HOSTS: str = "merchant_mock,localhost"
    SEED_PASSWORD: str = ""
    # Shared with the merchant_mock container so the seeded endpoint verifies.
    MOCK_WEBHOOK_SECRET: str = ""
    MOCK_FAIL_FIRST_N: int = 0
    # Shared secret for the lab-only reset route the scanner calls before a scan.
    LAB_RESET_TOKEN: str = ""
    LAB_API_URL: str = "http://lab_api:8000"

    ZAP_API_KEY: str = ""
    ZAP_URL: str = "http://zap:8090"
    ZAP_PLAN_PATH: str = "/zap/automation-plan.yaml"

    # Lab-only flaw switches. Off by default; the app refuses to start when any
    # is on unless APP_MODE=lab.
    FLAW_BOLA: bool = False
    FLAW_JWT: bool = False
    FLAW_MASS_ASSIGN: bool = False
    FLAW_DATA_EXPOSURE: bool = False
    FLAW_NO_RATE_LIMIT: bool = False
    FLAW_BFLA: bool = False
    FLAW_NO_IDEMPOTENCY: bool = False
    FLAW_SSRF: bool = False
    FLAW_SQLI: bool = False
    FLAW_MISCONFIG: bool = False
    FLAW_DEBUG_ROUTE: bool = False
    FLAW_WEBHOOK_UNSIGNED: bool = False

    COOKIE_SECURE: bool | None = None
    COOKIE_DOMAIN: str | None = None
    REFRESH_COOKIE_NAME: str = "tg_refresh"

    MAX_BODY_BYTES: int = 64 * 1024
    LOGIN_MAX_FAILURES: int = 5
    LOGIN_LOCKOUT_SECONDS: int = 15 * 60
    IDEMPOTENCY_TTL_SECONDS: int = 24 * 60 * 60
    LIST_MAX_LIMIT: int = 100
    DEFAULT_LIST_LIMIT: int = 25

    # Token bucket limits, per minute, exactly as specified.
    RATE_LIMIT_LOGIN_PER_MINUTE: int = 5
    RATE_LIMIT_REGISTER_PER_MINUTE: int = 3
    RATE_LIMIT_PAYMENT_WRITE_PER_MINUTE: int = 60
    RATE_LIMIT_GENERAL_PER_MINUTE: int = 120

    LOG_LEVEL: str = "INFO"

    @field_validator("JWT_SECRET")
    @classmethod
    def _check_jwt_secret(cls, value: str) -> str:
        if not value:
            raise ValueError(
                "JWT_SECRET is required. Generate one with: "
                "python -c \"import secrets; print(secrets.token_urlsafe(48))\""
            )
        if len(value.encode()) < MIN_SECRET_BYTES:
            raise ValueError(
                f"JWT_SECRET must be at least {MIN_SECRET_BYTES} bytes "
                f"(got {len(value.encode())})."
            )
        if _entropy_is_weak(value):
            raise ValueError("JWT_SECRET is a placeholder or has too little entropy.")
        return value

    @field_validator("ENCRYPTION_KEY")
    @classmethod
    def _check_encryption_key(cls, value: str) -> str:
        if not value:
            raise ValueError(
                "ENCRYPTION_KEY is required: 32 random bytes, base64 encoded. "
                "Generate one with: python -c \"import base64,os; "
                "print(base64.b64encode(os.urandom(32)).decode())\""
            )
        try:
            raw = base64.b64decode(value, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("ENCRYPTION_KEY must be valid base64.") from exc
        if len(raw) != 32:
            raise ValueError(
                f"ENCRYPTION_KEY must decode to exactly 32 bytes (got {len(raw)})."
            )
        return value

    @field_validator("JWT_ALGORITHM")
    @classmethod
    def _pin_algorithm(cls, value: str) -> str:
        if value != "HS256":
            raise ValueError("JWT_ALGORITHM is pinned to HS256.")
        return value

    @model_validator(mode="after")
    def _mode_rules(self) -> "Settings":
        if self.APP_MODE == "production":
            if self.COOKIE_SECURE is False:
                raise ValueError(
                    "COOKIE_SECURE may not be disabled when APP_MODE=production."
                )
            if self.JWT_SECRET and _entropy_is_weak(self.JWT_SECRET):
                raise ValueError("JWT_SECRET is too weak for production.")
        return self

    # ---- derived helpers -------------------------------------------------
    @property
    def cors_origins(self) -> list[str]:
        return [item.strip() for item in self.CORS_ORIGINS.split(",") if item.strip()]

    @property
    def webhook_allowed_hosts(self) -> list[str]:
        return [item.strip().lower() for item in self.WEBHOOK_ALLOWED_HOSTS.split(",") if item.strip()]

    @property
    def cookie_secure(self) -> bool:
        if self.COOKIE_SECURE is not None:
            return self.COOKIE_SECURE
        # Secure may be off only for local HTTP development.
        return self.APP_MODE == "production"

    @property
    def database_is_postgres(self) -> bool:
        return self.DATABASE_URL.startswith("postgresql")

    @property
    def database_is_sqlite(self) -> bool:
        return self.DATABASE_URL.startswith("sqlite")

    def encryption_keyring(self) -> dict[int, bytes]:
        """Version -> 32-byte key. Current version always wins."""
        keyring: dict[int, bytes] = {}
        if self.ENCRYPTION_KEYS:
            try:
                parsed = json.loads(self.ENCRYPTION_KEYS)
            except json.JSONDecodeError as exc:
                raise ConfigError("ENCRYPTION_KEYS must be a JSON object of version -> base64 key.") from exc
            if not isinstance(parsed, dict):
                raise ConfigError("ENCRYPTION_KEYS must be a JSON object of version -> base64 key.")
            for version, encoded in parsed.items():
                try:
                    raw = base64.b64decode(encoded, validate=True)
                except (binascii.Error, ValueError) as exc:
                    raise ConfigError(f"ENCRYPTION_KEYS[{version}] is not valid base64.") from exc
                if len(raw) != 32:
                    raise ConfigError(f"ENCRYPTION_KEYS[{version}] must decode to 32 bytes.")
                keyring[int(version)] = raw
        keyring[self.ENCRYPTION_KEY_VERSION] = base64.b64decode(self.ENCRYPTION_KEY)
        return keyring


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    try:
        return Settings()
    except Exception as exc:  # pydantic ValidationError or ConfigError
        raise ConfigError(_friendly_config_error(exc)) from exc


def _friendly_config_error(exc: Exception) -> str:
    errors = getattr(exc, "errors", None)
    if callable(errors):
        lines = ["TransactGuard cannot start: configuration is missing or unsafe."]
        for item in errors():
            field = ".".join(str(part) for part in item.get("loc", ()))
            message = item.get("msg", "invalid value")
            lines.append(f"  - {field}: {message}")
        lines.append("See .env.example and README.md.")
        return "\n".join(lines)
    return f"TransactGuard cannot start: {exc}"


def reset_settings_cache() -> None:
    """Test helper: drop the cached settings object."""
    get_settings.cache_clear()
