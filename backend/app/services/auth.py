"""Registration, login, lockout and refresh-token rotation."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.errors import AppError, ConflictError, UnauthorizedError
from app.core.security import (
    create_access_token,
    generate_refresh_token,
    hash_password,
    hash_token,
    verify_password,
)
from app.models.base import utcnow
from app.models.merchant import Merchant
from app.models.token import RefreshToken
from app.models.user import User
from app.services.audit import AuditService, AuditSink
from app.services.payments import RequestMeta

GENERIC_LOGIN_ERROR = "Invalid email or password."

_dummy_hash: str | None = None


def _dummy_password_hash() -> str:
    """A real argon2 hash, computed once, so an unknown email costs the same
    verification time as a known one."""
    global _dummy_hash
    if _dummy_hash is None:
        import secrets

        _dummy_hash = hash_password(secrets.token_urlsafe(24))
    return _dummy_hash


@dataclass
class IssuedSession:
    access_token: str
    expires_in: int
    refresh_token: str
    refresh_expires_at: datetime
    user: User


async def register_merchant(
    session: AsyncSession,
    *,
    merchant_name: str,
    email: str,
    password: str,
    meta: RequestMeta,
    role: str | None = None,
    merchant_id: uuid.UUID | None = None,
) -> User:
    existing = (await session.execute(select(User).where(User.email == email))).scalar_one_or_none()
    if existing is not None:
        raise ConflictError("An account with this email already exists.", code="email_taken")

    merchant = Merchant(name=merchant_name.strip(), status="active")
    session.add(merchant)
    await session.flush()

    # Self-registration always creates a merchant owner. role and merchant_id
    # are only non-None under the lab flaw FLAW_MASS_ASSIGN, which the route
    # refuses to honour outside APP_MODE=lab.
    effective_role = role or "merchant_owner"
    effective_merchant = merchant_id if (role and role in ("admin", "analyst", "auditor")) else merchant.id
    user = User(
        email=email,
        password_hash=hash_password(password),
        role=effective_role,
        merchant_id=effective_merchant,
        is_active=True,
    )
    session.add(user)
    await session.flush()

    await AuditService(session).append(
        action="auth.registered",
        resource_type="user",
        resource_id=user.id,
        actor_id=user.id,
        ip=meta.ip,
        request_id=meta.request_id,
        metadata={"merchant_id": str(merchant.id)},
    )
    return user


async def authenticate(
    session: AsyncSession,
    *,
    email: str,
    password: str,
    meta: RequestMeta,
    sink: AuditSink | None = None,
) -> User:
    settings = get_settings()
    now = utcnow()
    user = (await session.execute(select(User).where(User.email == email))).scalar_one_or_none()

    if user is None:
        # Same shape and timing as a wrong password for an existing account.
        verify_password(_dummy_password_hash(), password)
        await _record_failure(
            session,
            sink,
            action="auth.login_failed",
            user_id=None,
            meta=meta,
            metadata={"reason": "unknown_email"},
        )
        raise UnauthorizedError(GENERIC_LOGIN_ERROR, code="invalid_credentials")

    if user.locked_until is not None:
        locked_until = user.locked_until
        if locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=timezone.utc)
        if locked_until > now:
            await _record_failure(
                session,
                sink,
                action="auth.login_blocked",
                user_id=user.id,
                meta=meta,
                metadata={"reason": "locked"},
            )
            # Deliberately identical to a bad password: never reveal existence.
            raise UnauthorizedError(GENERIC_LOGIN_ERROR, code="invalid_credentials")
        user.locked_until = None
        user.failed_logins = 0

    if not user.is_active:
        await _record_failure(
            session,
            sink,
            action="auth.login_blocked",
            user_id=user.id,
            meta=meta,
            metadata={"reason": "inactive"},
        )
        raise UnauthorizedError(GENERIC_LOGIN_ERROR, code="invalid_credentials")

    if not verify_password(user.password_hash, password):
        user.failed_logins += 1
        locked = user.failed_logins >= settings.LOGIN_MAX_FAILURES
        if locked:
            user.locked_until = now + timedelta(seconds=settings.LOGIN_LOCKOUT_SECONDS)
            user.failed_logins = 0
        await session.flush()
        # The counter must survive the 401, so it is committed here.
        await session.commit()
        await _record_failure(
            session,
            sink,
            action="auth.login_failed",
            user_id=user.id,
            meta=meta,
            metadata={"reason": "bad_password", "locked": locked},
        )
        raise UnauthorizedError(GENERIC_LOGIN_ERROR, code="invalid_credentials")

    user.failed_logins = 0
    user.locked_until = None
    user.last_login_at = now
    await session.flush()
    await AuditService(session).append(
        action="auth.login",
        resource_type="user",
        resource_id=user.id,
        actor_id=user.id,
        ip=meta.ip,
        request_id=meta.request_id,
        metadata={},
    )
    return user


def issue_access_token(user: User) -> tuple[str, int]:
    settings = get_settings()
    token, _claims = create_access_token(
        subject=str(user.id),
        role=user.role,
        merchant_id=str(user.merchant_id) if user.merchant_id else None,
        secret=settings.JWT_SECRET,
        issuer=settings.JWT_ISSUER,
        audience=settings.JWT_AUDIENCE,
        ttl_seconds=settings.ACCESS_TOKEN_TTL_SECONDS,
    )
    return token, settings.ACCESS_TOKEN_TTL_SECONDS


async def start_session(
    session: AsyncSession,
    user: User,
    *,
    meta: RequestMeta,
    user_agent: str | None = None,
    family_id: uuid.UUID | None = None,
) -> IssuedSession:
    settings = get_settings()
    raw, digest = generate_refresh_token()
    expires_at = utcnow() + timedelta(seconds=settings.REFRESH_TOKEN_TTL_SECONDS)
    row = RefreshToken(
        user_id=user.id,
        token_hash=digest,
        family_id=family_id or uuid.uuid4(),
        expires_at=expires_at,
        user_agent=(user_agent or "")[:300] or None,
        ip=meta.ip,
    )
    session.add(row)
    await session.flush()
    access, ttl = issue_access_token(user)
    return IssuedSession(
        access_token=access,
        expires_in=ttl,
        refresh_token=raw,
        refresh_expires_at=expires_at,
        user=user,
    )


async def _record_failure(
    session: AsyncSession,
    sink: AuditSink | None,
    *,
    action: str,
    user_id: uuid.UUID | None,
    meta: RequestMeta,
    resource_type: str = "user",
    resource_id: uuid.UUID | None = None,
    metadata: dict | None = None,
) -> None:
    """Audit a rejected request in a separate transaction.

    The request itself is about to fail, so an in-transaction audit row would
    roll back with it and the failure would vanish from the log.
    """
    payload = dict(
        action=action,
        resource_type=resource_type,
        resource_id=resource_id if resource_id is not None else user_id,
        actor_id=user_id,
        ip=meta.ip,
        request_id=meta.request_id,
        metadata=metadata or {},
    )
    if sink is not None:
        await sink.record(**payload)
    else:
        await AuditService(session).append(**payload)


async def _revoke_family(session: AsyncSession, family_id: uuid.UUID, reason: str) -> int:
    result = await session.execute(
        update(RefreshToken)
        .where(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=utcnow(), revoked_reason=reason)
    )
    return result.rowcount or 0


async def rotate_refresh_token(
    session: AsyncSession,
    *,
    raw_token: str,
    meta: RequestMeta,
    user_agent: str | None = None,
    sink: AuditSink | None = None,
) -> IssuedSession:
    settings = get_settings()
    now = utcnow()
    digest = hash_token(raw_token)
    row = (
        await session.execute(select(RefreshToken).where(RefreshToken.token_hash == digest))
    ).scalar_one_or_none()

    if row is None:
        raise UnauthorizedError("Refresh token is not valid.", code="invalid_refresh_token")

    if row.revoked_at is not None:
        # Reuse of a rotated token: assume theft and kill the whole family.
        revoked = await _revoke_family(session, row.family_id, "reuse_detected")
        await session.commit()
        await _record_failure(
            session,
            sink,
            action="auth.refresh_reuse_detected",
            user_id=row.user_id,
            resource_type="refresh_token",
            resource_id=row.id,
            meta=meta,
            metadata={"family_id": str(row.family_id), "revoked": revoked},
        )
        raise UnauthorizedError(
            "Refresh token was already used. Sign in again.", code="refresh_token_reused"
        )

    expires_at = row.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at <= now:
        row.revoked_at = now
        row.revoked_reason = "expired"
        await session.flush()
        await session.commit()
        raise UnauthorizedError("Refresh token expired.", code="refresh_token_expired")

    user = await session.get(User, row.user_id)
    if user is None or not user.is_active:
        await _revoke_family(session, row.family_id, "user_inactive")
        raise UnauthorizedError("Refresh token is not valid.", code="invalid_refresh_token")

    issued = await start_session(
        session, user, meta=meta, user_agent=user_agent, family_id=row.family_id
    )
    row.revoked_at = now
    row.revoked_reason = "rotated"
    # Link the replacement for the audit trail.
    replacement = (
        await session.execute(
            select(RefreshToken)
            .where(RefreshToken.family_id == row.family_id, RefreshToken.revoked_at.is_(None))
            .order_by(RefreshToken.created_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    if replacement is not None:
        row.replaced_by_id = replacement.id
    await session.flush()
    return issued


async def logout(
    session: AsyncSession, *, raw_token: str | None, meta: RequestMeta
) -> bool:
    if not raw_token:
        return False
    digest = hash_token(raw_token)
    row = (
        await session.execute(select(RefreshToken).where(RefreshToken.token_hash == digest))
    ).scalar_one_or_none()
    if row is None:
        return False
    await _revoke_family(session, row.family_id, "logout")
    await AuditService(session).append(
        action="auth.logout",
        resource_type="user",
        resource_id=row.user_id,
        actor_id=row.user_id,
        ip=meta.ip,
        request_id=meta.request_id,
        metadata={},
    )
    return True
