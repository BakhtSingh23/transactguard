"""Shared dependencies: authentication, permissions, tenant scope, pagination."""

from __future__ import annotations

import base64
import json
import uuid
from dataclasses import dataclass
from dataclasses import dataclass
from datetime import datetime

from fastapi import Depends, Header, Query, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.db import get_session
from app.core.errors import AppError, ForbiddenError, UnauthorizedError
from app.core.flawstate import get_flaws
from app.core.permissions import (
    CROSS_MERCHANT_ROLES,
    is_merchant_role,
    is_platform_role,
    role_has_permission,
)
from app.core.rate_limit import enforce, user_key
from app.core.security import ExpiredTokenError, InvalidTokenError, decode_access_token
from app.models.user import User
from app.services.audit import get_audit_sink
from app.services.payments import RequestMeta


@dataclass(frozen=True)
class Cursor:
    created_at: datetime
    id: uuid.UUID


def request_meta(request: Request) -> RequestMeta:
    state = getattr(request, "state", None)
    return RequestMeta(
        ip=getattr(state, "client_ip", None),
        request_id=getattr(state, "request_id", None),
    )


def _bearer(authorization: str | None) -> str:
    if not authorization:
        raise UnauthorizedError("Authentication required.")
    parts = authorization.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise UnauthorizedError("Authentication required.")
    return parts[1].strip()


async def get_current_user(
    request: Request,
    authorization: str | None = Header(default=None),
    session: AsyncSession = Depends(get_session),
) -> User:
    settings = get_settings()
    token = _bearer(authorization)
    if get_flaws().enabled("FLAW_JWT"):
        claims = _unverified_claims(token)
    else:
        claims = _verified_claims(token, settings)
    return await _load_user_from_claims(request, session, claims)


def _verified_claims(token: str, settings):
    try:
        claims = decode_access_token(
            token,
            secret=settings.JWT_SECRET,
            issuer=settings.JWT_ISSUER,
            audience=settings.JWT_AUDIENCE,
        )
    except ExpiredTokenError as exc:
        raise UnauthorizedError("Access token expired.", code="token_expired") from exc
    except InvalidTokenError as exc:
        raise UnauthorizedError("Access token is not valid.", code="invalid_token") from exc
    return claims


@dataclass
class _LabClaims:
    sub: str
    role: str
    merchant_id: str | None
    jti: str = "lab"


def _unverified_claims(token: str) -> "_LabClaims":
    """Lab flaw FLAW_JWT: the token is trusted without any verification."""
    import jwt as pyjwt

    try:
        payload = pyjwt.decode(token, options={"verify_signature": False, "verify_exp": False})
    except Exception as exc:
        raise UnauthorizedError("Access token is not valid.", code="invalid_token") from exc
    return _LabClaims(
        sub=str(payload.get("sub", "")),
        role=str(payload.get("role", "merchant_staff")),
        merchant_id=payload.get("merchant_id"),
    )


async def _load_user_from_claims(request: Request, session: AsyncSession, claims) -> User:
    settings = get_settings()
    try:
        user_id = uuid.UUID(claims.sub)
    except ValueError as exc:
        raise UnauthorizedError("Access token is not valid.", code="invalid_token") from exc

    user = await session.get(User, user_id)
    if user is None or not user.is_active:
        raise UnauthorizedError("Access token is not valid.", code="invalid_token")

    # The database is the source of truth for role; a demoted user loses access
    # immediately instead of when their token expires.
    request.state.user = user
    request.state.claims = claims
    await enforce(user_key(user.id), settings.RATE_LIMIT_GENERAL_PER_MINUTE)
    return user


async def _audit_denial(request: Request, user: User | None, permission: str) -> None:
    await get_audit_sink().record(
        action="auth.permission_denied",
        resource_type="permission",
        resource_id=permission,
        actor_id=user.id if user else None,
        ip=getattr(request.state, "client_ip", None),
        request_id=getattr(request.state, "request_id", None),
        metadata={
            "permission": permission,
            "role": user.role if user else None,
            "path": request.url.path,
            "method": request.method,
        },
    )


def require_permission(permission: str):
    """Deny by default: an unknown permission or role never passes."""

    async def dependency(
        request: Request, user: User = Depends(get_current_user)
    ) -> User:
        if get_flaws().enabled("FLAW_BFLA"):
            return user
        if not role_has_permission(user.role, permission):
            await _audit_denial(request, user, permission)
            raise ForbiddenError()
        return user

    return dependency


def merchant_scope(user: User) -> uuid.UUID | None:
    """None means 'every merchant' and is only ever returned for cross-merchant roles."""
    if user.role in CROSS_MERCHANT_ROLES:
        return None
    if is_merchant_role(user.role) and user.merchant_id is not None:
        return user.merchant_id
    return None


def require_merchant_actor(user: User) -> uuid.UUID:
    """Merchant-scoped writes need a concrete merchant."""
    if user.merchant_id is None:
        raise ForbiddenError("This action requires a merchant account.")
    return user.merchant_id


def encode_cursor(created_at: datetime, row_id: uuid.UUID) -> str:
    payload = {"c": created_at.isoformat(), "i": str(row_id)}
    return base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")


def decode_cursor(cursor: str | None) -> Cursor | None:
    if not cursor:
        return None
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        payload = json.loads(base64.urlsafe_b64decode(padded.encode()).decode())
        return Cursor(created_at=datetime.fromisoformat(payload["c"]), id=uuid.UUID(payload["i"]))
    except Exception as exc:
        raise AppError("invalid_cursor", "Cursor is not valid.", 400) from exc


def pagination(
    limit: int = Query(default=25, ge=1, le=100),
    cursor: str | None = Query(default=None),
) -> tuple[int, Cursor | None]:
    return limit, decode_cursor(cursor)
