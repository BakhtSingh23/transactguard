"""Password hashing, JWT access tokens and refresh-token material."""

from __future__ import annotations

import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 256
REFRESH_TOKEN_BYTES = 48

# argon2id with deliberately explicit parameters.
_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,  # 64 MiB
    parallelism=4,
    hash_len=32,
    salt_len=16,
)


class PasswordPolicyError(ValueError):
    pass


class TokenError(Exception):
    """Base class for token failures."""


class ExpiredTokenError(TokenError):
    pass


class InvalidTokenError(TokenError):
    pass


def validate_password_strength(password: str) -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise PasswordPolicyError(
            f"Password must be at least {MIN_PASSWORD_LENGTH} characters."
        )
    if len(password) > MAX_PASSWORD_LENGTH:
        raise PasswordPolicyError(
            f"Password must be at most {MAX_PASSWORD_LENGTH} characters."
        )


def hash_password(password: str) -> str:
    validate_password_strength(password)
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    """Constant-time verification. Never raises for a bad password."""
    if not password_hash or password is None:
        return False
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    try:
        return _hasher.check_needs_rehash(password_hash)
    except InvalidHashError:
        return True


@dataclass(frozen=True)
class AccessTokenClaims:
    sub: str
    role: str
    merchant_id: str | None
    jti: str
    iat: datetime
    exp: datetime
    iss: str
    aud: str


def create_access_token(
    *,
    subject: str,
    role: str,
    merchant_id: str | None,
    secret: str,
    issuer: str,
    audience: str,
    ttl_seconds: int,
    now: datetime | None = None,
) -> tuple[str, AccessTokenClaims]:
    issued = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    expires = issued + timedelta(seconds=ttl_seconds)
    jti = str(uuid.uuid4())
    payload = {
        "sub": subject,
        "role": role,
        "merchant_id": merchant_id,
        "iat": int(issued.timestamp()),
        "exp": int(expires.timestamp()),
        "jti": jti,
        "iss": issuer,
        "aud": audience,
    }
    token = jwt.encode(payload, secret, algorithm="HS256")
    claims = AccessTokenClaims(
        sub=subject,
        role=role,
        merchant_id=merchant_id,
        jti=jti,
        iat=issued,
        exp=expires,
        iss=issuer,
        aud=audience,
    )
    return token, claims


def decode_access_token(
    token: str,
    *,
    secret: str,
    issuer: str,
    audience: str,
    now: datetime | None = None,
) -> AccessTokenClaims:
    if not token or not isinstance(token, str):
        raise InvalidTokenError("missing token")
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError as exc:
        raise InvalidTokenError("malformed token") from exc
    # Pin the algorithm: an attacker-supplied "none" or a different family
    # must never be accepted.
    if header.get("alg") != "HS256":
        raise InvalidTokenError("unsupported token algorithm")
    try:
        payload = jwt.decode(
            token,
            secret,
            algorithms=["HS256"],
            audience=audience,
            issuer=issuer,
            options={
                "require": ["exp", "iat", "sub", "jti", "iss", "aud"],
                "verify_exp": True,
                "verify_iat": True,
                "verify_aud": True,
                "verify_iss": True,
                "verify_signature": True,
            },
            leeway=0,
        )
    except jwt.ExpiredSignatureError as exc:
        raise ExpiredTokenError("token expired") from exc
    except jwt.PyJWTError as exc:
        raise InvalidTokenError("invalid token") from exc

    if now is not None and int(payload["exp"]) <= int(now.timestamp()):
        raise ExpiredTokenError("token expired")
    if not isinstance(payload.get("role"), str):
        raise InvalidTokenError("token missing role")
    merchant_id = payload.get("merchant_id")
    if merchant_id is not None and not isinstance(merchant_id, str):
        raise InvalidTokenError("token merchant_id invalid")
    return AccessTokenClaims(
        sub=str(payload["sub"]),
        role=payload["role"],
        merchant_id=merchant_id,
        jti=str(payload["jti"]),
        iat=datetime.fromtimestamp(int(payload["iat"]), tz=timezone.utc),
        exp=datetime.fromtimestamp(int(payload["exp"]), tz=timezone.utc),
        iss=str(payload["iss"]),
        aud=str(payload["aud"]),
    )


def generate_refresh_token() -> tuple[str, str]:
    """Return (raw token, sha256 hex hash). Only the hash is stored."""
    raw = secrets.token_urlsafe(REFRESH_TOKEN_BYTES)
    return raw, hash_token(raw)


def hash_token(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()
