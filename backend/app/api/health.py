from __future__ import annotations

import logging

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app import __version__
from app.core.config import get_settings
from app.core.db import get_session

logger = logging.getLogger("transactguard.health")

router = APIRouter(tags=["health"])


@router.get("/health", summary="Liveness")
async def health() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


@router.get("/ready", summary="Readiness (checks the database)")
async def ready(session: AsyncSession = Depends(get_session)) -> JSONResponse:
    settings = get_settings()
    try:
        await session.execute(text("SELECT 1"))
    except Exception as exc:  # pragma: no cover - depends on a broken database
        logger.error("readiness database check failed: %s", type(exc).__name__)
        return JSONResponse(
            status_code=503,
            content={"status": "unavailable", "checks": {"database": "error"}},
        )
    return JSONResponse(
        status_code=200,
        content={
            "status": "ready",
            "mode": settings.APP_MODE,
            "checks": {"database": "ok"},
        },
    )
