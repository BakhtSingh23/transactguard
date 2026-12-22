from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user, request_meta
from app.core.config import get_settings
from app.core.errors import AppError
from app.core.flawstate import get_flaws
from app.core.permissions import ALL_ROLES
from app.core.db import get_session
from app.core.permissions import permissions_for_role
from app.core.rate_limit import (
    enforce,
    limits,
    login_email_key,
    login_ip_key,
    register_ip_key,
)
from app.models.user import User
from app.schemas.auth import LoginRequest, LoginResponse, MeResponse, RegisterRequest, UserSummary
from app.services import auth as auth_service
from app.services.audit import get_audit_sink

router = APIRouter(prefix="/auth", tags=["auth"])

REFRESH_COOKIE_PATH = "/api/v1/auth"


def _set_refresh_cookie(response: Response, token: str, max_age: int) -> None:
    settings = get_settings()
    response.set_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        value=token,
        max_age=max_age,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
        path=REFRESH_COOKIE_PATH,
        domain=settings.COOKIE_DOMAIN,
    )


def _clear_refresh_cookie(response: Response) -> None:
    settings = get_settings()
    response.delete_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        path=REFRESH_COOKIE_PATH,
        domain=settings.COOKIE_DOMAIN,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="strict",
    )


@router.post(
    "/register",
    response_model=LoginResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a merchant and its owner",
)
async def register(
    payload: RegisterRequest,
    request: Request,
    response: Response,
    session: AsyncSession = Depends(get_session),
) -> LoginResponse:
    meta = request_meta(request)
    await enforce(register_ip_key(meta.ip or "unknown"), limits()["register"])

    mass_assignment = get_flaws().enabled("FLAW_MASS_ASSIGN")
    if not mass_assignment and (payload.role is not None or payload.merchant_id is not None):
        raise AppError(
            "validation_error",
            "role and merchant_id are set by the server and must not be sent.",
            422,
        )
    if mass_assignment and payload.role is not None and payload.role not in ALL_ROLES:
        raise AppError("validation_error", "Unknown role.", 422)

    user = await auth_service.register_merchant(
        session,
        merchant_name=payload.merchant_name,
        email=payload.email,
        password=payload.password,
        meta=meta,
        role=payload.role if mass_assignment else None,
        merchant_id=payload.merchant_id if mass_assignment else None,
    )
    issued = await auth_service.start_session(
        session, user, meta=meta, user_agent=request.headers.get("user-agent")
    )
    await session.commit()
    _set_refresh_cookie(response, issued.refresh_token, get_settings().REFRESH_TOKEN_TTL_SECONDS)
    return LoginResponse(
        access_token=issued.access_token,
        expires_in=issued.expires_in,
        user=UserSummary.model_validate(user),
    )


@router.post("/login", response_model=LoginResponse, summary="Sign in")
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    session: AsyncSession = Depends(get_session),
) -> LoginResponse:
    meta = request_meta(request)
    limit = limits()["login"]
    await enforce(login_ip_key(meta.ip or "unknown"), limit)
    await enforce(login_email_key(payload.email), limit)
    user = await auth_service.authenticate(
        session,
        email=payload.email,
        password=payload.password,
        meta=meta,
        sink=get_audit_sink(),
    )
    issued = await auth_service.start_session(
        session, user, meta=meta, user_agent=request.headers.get("user-agent")
    )
    await session.commit()
    _set_refresh_cookie(response, issued.refresh_token, get_settings().REFRESH_TOKEN_TTL_SECONDS)
    return LoginResponse(
        access_token=issued.access_token,
        expires_in=issued.expires_in,
        user=UserSummary.model_validate(user),
    )


@router.post("/refresh", response_model=LoginResponse, summary="Rotate the refresh token")
async def refresh(
    request: Request,
    response: Response,
    session: AsyncSession = Depends(get_session),
) -> LoginResponse:
    settings = get_settings()
    raw = request.cookies.get(settings.REFRESH_COOKIE_NAME)
    if not raw:
        raise auth_service.UnauthorizedError("Refresh token missing.", code="invalid_refresh_token")
    issued = await auth_service.rotate_refresh_token(
        session,
        raw_token=raw,
        meta=request_meta(request),
        user_agent=request.headers.get("user-agent"),
        sink=get_audit_sink(),
    )
    await session.commit()
    _set_refresh_cookie(response, issued.refresh_token, settings.REFRESH_TOKEN_TTL_SECONDS)
    return LoginResponse(
        access_token=issued.access_token,
        expires_in=issued.expires_in,
        user=UserSummary.model_validate(issued.user),
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT, summary="Sign out")
async def logout(
    request: Request,
    response: Response,
    session: AsyncSession = Depends(get_session),
) -> Response:
    settings = get_settings()
    raw = request.cookies.get(settings.REFRESH_COOKIE_NAME)
    await auth_service.logout(session, raw_token=raw, meta=request_meta(request))
    await session.commit()
    _clear_refresh_cookie(response)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


@router.get("/me", response_model=MeResponse, summary="Current user and permissions")
async def me(user: User = Depends(get_current_user)) -> MeResponse:
    return MeResponse(
        user=UserSummary.model_validate(user),
        permissions=permissions_for_role(user.role),
    )
