"""merchant_mock: the receiving end of TransactGuard's webhooks.

A deliberately small service. It verifies the signature exactly the way the
specification says a receiver must: constant-time comparison, a 300 second
timestamp window, and repeated event IDs ignored.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

APP_NAME = "merchant_mock"
SIGNATURE_TOLERANCE_SECONDS = 300
MAX_KEPT_EVENTS = 500

secret = os.environ.get("MOCK_WEBHOOK_SECRET", "")
fail_first_n = int(os.environ.get("MOCK_FAIL_FIRST_N", "0") or 0)

app = FastAPI(title=APP_NAME, version="0.1.0")
_received: deque[dict[str, Any]] = deque(maxlen=MAX_KEPT_EVENTS)
_seen_event_ids: deque[str] = deque(maxlen=MAX_KEPT_EVENTS)
_attempts = {"count": 0}


def parse_signature(header: str | None) -> tuple[int, str] | None:
    if not header:
        return None
    timestamp: int | None = None
    signature: str | None = None
    for part in header.split(","):
        key, _, value = part.strip().partition("=")
        if key == "t":
            try:
                timestamp = int(value)
            except ValueError:
                return None
        elif key == "v1":
            signature = value
    if timestamp is None or not signature:
        return None
    return timestamp, signature


@app.get("/health")
async def health() -> dict[str, Any]:
    return {"status": "ok", "received": len(_received), "fail_first_n": fail_first_n}


@app.get("/received")
async def received() -> dict[str, Any]:
    return {"count": len(_received), "events": list(_received)}


@app.post("/webhooks/{merchant_slug}")
async def receive(merchant_slug: str, request: Request) -> JSONResponse:
    global fail_first_n
    body = await request.body()
    _attempts["count"] += 1

    if fail_first_n > 0:
        fail_first_n -= 1
        return JSONResponse(
            status_code=500,
            content={"ok": False, "reason": "simulated_failure", "attempt": _attempts["count"]},
        )

    parsed = parse_signature(request.headers.get("X-TG-Signature"))
    if parsed is None:
        return JSONResponse(status_code=400, content={"ok": False, "reason": "missing_signature"})
    timestamp, signature = parsed

    if abs(time.time() - timestamp) > SIGNATURE_TOLERANCE_SECONDS:
        return JSONResponse(
            status_code=400, content={"ok": False, "reason": "timestamp_out_of_tolerance"}
        )
    if not secret:
        return JSONResponse(status_code=500, content={"ok": False, "reason": "no_secret_configured"})

    expected = hmac.new(
        secret.encode("utf-8"), f"{timestamp}.".encode("utf-8") + body, hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(expected, signature):
        return JSONResponse(status_code=400, content={"ok": False, "reason": "signature_mismatch"})

    event_id = request.headers.get("X-TG-Event-Id", "")
    if event_id and event_id in _seen_event_ids:
        return JSONResponse(status_code=200, content={"ok": True, "duplicate": True})

    if event_id:
        _seen_event_ids.append(event_id)
    _received.append(
        {
            "event_id": event_id,
            "event_type": request.headers.get("X-TG-Event-Type"),
            "merchant": merchant_slug,
            "received_at": datetime.now(timezone.utc).isoformat(),
            "body_sha256": hashlib.sha256(body).hexdigest(),
        }
    )
    return JSONResponse(status_code=200, content={"ok": True})
