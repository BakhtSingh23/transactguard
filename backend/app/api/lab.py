"""Routes that exist only in the lab target (APP_MODE=lab).

Each one is a documented flaw of the lab, and each is switchable. They are never
mounted in the main application.
"""

from __future__ import annotations

import hmac
import hashlib
import json
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app import __version__
from app.core.config import get_settings
from app.core.db import get_session
from app.core.flawstate import get_flaws
from app.core.permissions import role_has_permission
from app.api.deps import get_current_user
from app.core.db import get_session as _get_session
from app.models.user import User

router = APIRouter(tags=["lab"])


@router.get("/api/v1/payments/search", summary="Lab: payment search")
async def search_payments(
    q: str = Query(default="", max_length=200),
    _actor: User = Depends(get_current_user),
    session: AsyncSession = Depends(get_session),
) -> dict[str, Any]:
    if get_flaws().enabled("FLAW_SQLI"):
        # Lab flaw: string interpolation straight into SQL.
        statement = (
            "SELECT id, amount, status FROM payments "
            f"WHERE description LIKE '%{q}%' ORDER BY created_at DESC LIMIT 20"
        )
        rows = (await session.execute(text(statement))).all()
    else:
        statement = (
            "SELECT id, amount, status FROM payments "
            "WHERE description LIKE :pattern ORDER BY created_at DESC LIMIT 20"
        )
        rows = (await session.execute(text(statement), {"pattern": f"%{q}%"})).all()
    return {"query": q, "results": [list(row) for row in rows]}


@router.post("/lab/reset", summary="Lab: reset and reseed the lab database")
async def reset_lab(request: Request, session: AsyncSession = Depends(get_session)) -> JSONResponse:
    expected = request.app.state.settings.LAB_RESET_TOKEN
    provided = request.headers.get("X-Lab-Token", "")
    if not expected:
        return JSONResponse(status_code=503, content={"ok": False, "reason": "reset_disabled"})
    if not hmac.compare_digest(expected, provided):
        return JSONResponse(status_code=403, content={"ok": False, "reason": "bad_token"})
    from app.lab_seed import reset_and_seed

    summary = await reset_and_seed(session)
    await session.commit()
    return JSONResponse(status_code=200, content={"ok": True, **summary})


@router.get("/api/v1/debug/config", summary="Lab: debug configuration")
async def debug_config(request: Request) -> dict[str, Any]:
    flaws = get_flaws()
    if not flaws.enabled("FLAW_DEBUG_ROUTE"):
        return JSONResponse(status_code=404, content={"error": {"code": "not_found"}})
    # The app's own settings, not the process-wide cache: a lab app built with
    # APP_MODE=lab must report lab, whatever the environment says.
    settings = request.app.state.settings
    # Lab flaw: build and configuration detail, including which flaws are live.
    return {
        "version": __version__,
        "app_mode": settings.APP_MODE,
        "database_driver": settings.DATABASE_URL.split(":", 1)[0],
        "flaws": list(flaws.enabled_switches),
        "allowed_hosts": settings.webhook_allowed_hosts,
        "cors_origins": settings.cors_origins,
    }


@router.post("/lab/webhooks/receive", summary="Lab: unsigned webhook receiver")
async def lab_receive_webhook(request: Request) -> JSONResponse:
    flaws = get_flaws()
    body = await request.body()
    if flaws.enabled("FLAW_WEBHOOK_UNSIGNED"):
        # Lab flaw: no signature check at all.
        return JSONResponse(status_code=200, content={"ok": True, "verified": False})

    settings = get_settings()
    header = request.headers.get("X-TG-Signature", "")
    secret = settings.MOCK_WEBHOOK_SECRET
    if not secret or not header:
        return JSONResponse(status_code=400, content={"ok": False, "reason": "missing_signature"})
    try:
        parts = dict(part.strip().split("=", 1) for part in header.split(","))
        timestamp = int(parts["t"])
        signature = parts["v1"]
    except Exception:
        return JSONResponse(status_code=400, content={"ok": False, "reason": "malformed_signature"})
    expected = hmac.new(
        secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected, signature):
        return JSONResponse(status_code=400, content={"ok": False, "reason": "signature_mismatch"})
    return JSONResponse(status_code=200, content={"ok": True, "verified": True})
