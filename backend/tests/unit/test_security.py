from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

import jwt
import pytest

from app.core.security import (
    ExpiredTokenError,
    InvalidTokenError,
    PasswordPolicyError,
    create_access_token,
    decode_access_token,
    generate_refresh_token,
    hash_password,
    hash_token,
    validate_password_strength,
    verify_password,
)

SECRET = "unit-test-secret-value-0123456789abcdef"
ISS = "transactguard"
AUD = "transactguard-api"


def _issue(**overrides):
    kwargs = dict(
        subject="11111111-1111-1111-1111-111111111111",
        role="merchant_owner",
        merchant_id="22222222-2222-2222-2222-222222222222",
        secret=SECRET,
        issuer=ISS,
        audience=AUD,
        ttl_seconds=900,
    )
    kwargs.update(overrides)
    return create_access_token(**kwargs)


def _decode(token, **overrides):
    kwargs = dict(secret=SECRET, issuer=ISS, audience=AUD)
    kwargs.update(overrides)
    return decode_access_token(token, **kwargs)


def test_password_hash_and_verify():
    hashed = hash_password("correct horse battery")
    assert hashed.startswith("$argon2id$")
    assert verify_password(hashed, "correct horse battery") is True
    assert verify_password(hashed, "wrong password here") is False
    assert verify_password("not-a-hash", "anything at all") is False


def test_password_minimum_length():
    with pytest.raises(PasswordPolicyError):
        validate_password_strength("short")
    validate_password_strength("twelve-chars")


def test_hash_is_salted():
    assert hash_password("same password value") != hash_password("same password value")


def test_access_token_round_trip():
    token, claims = _issue()
    decoded = _decode(token)
    assert decoded.sub == claims.sub
    assert decoded.role == "merchant_owner"
    assert decoded.merchant_id == claims.merchant_id
    assert decoded.jti == claims.jti
    assert decoded.iss == ISS and decoded.aud == AUD


def test_tampered_signature_is_rejected():
    token, _ = _issue()
    header, payload, signature = token.split(".")
    forged = f"{header}.{payload}.{signature[:-4]}AAAA"
    with pytest.raises(InvalidTokenError):
        _decode(forged)


def test_wrong_secret_is_rejected():
    token, _ = _issue()
    with pytest.raises(InvalidTokenError):
        _decode(token, secret="a-different-secret-value-0123456789abcdef")


def test_expired_token_is_rejected():
    past = datetime.now(timezone.utc) - timedelta(hours=2)
    token, _ = _issue(now=past, ttl_seconds=60)
    with pytest.raises(ExpiredTokenError):
        _decode(token)


def test_alg_none_is_rejected():
    payload = {
        "sub": "x",
        "role": "admin",
        "merchant_id": None,
        "iat": int(time.time()),
        "exp": int(time.time()) + 600,
        "jti": "abc",
        "iss": ISS,
        "aud": AUD,
    }
    unsigned = jwt.encode(payload, key="", algorithm="none")
    with pytest.raises(InvalidTokenError):
        _decode(unsigned)


def test_wrong_issuer_is_rejected():
    token, _ = _issue(issuer="someone-else")
    with pytest.raises(InvalidTokenError):
        _decode(token)


def test_wrong_audience_is_rejected():
    token, _ = _issue(audience="another-api")
    with pytest.raises(InvalidTokenError):
        _decode(token)


def test_missing_claims_are_rejected():
    payload = {
        "sub": "x",
        "role": "admin",
        "iat": int(time.time()),
        "exp": int(time.time()) + 600,
        "iss": ISS,
        "aud": AUD,
    }
    token = jwt.encode(payload, SECRET, algorithm="HS256")
    with pytest.raises(InvalidTokenError):
        _decode(token)


def test_refresh_tokens_are_random_and_hashed():
    raw1, hash1 = generate_refresh_token()
    raw2, hash2 = generate_refresh_token()
    assert raw1 != raw2
    assert hash1 == hash_token(raw1)
    assert len(hash1) == 64
    assert raw1 not in hash1
