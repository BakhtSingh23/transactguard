"""Request identity, body-size limit, security headers and access logging."""

from __future__ import annotations

import logging
import time
import uuid
from typing import Awaitable, Callable

from starlette.datastructures import Headers, MutableHeaders
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.errors import error_body

logger = logging.getLogger("transactguard.access")

REQUEST_ID_HEADER = "X-Request-ID"

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-site",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    "Cache-Control": "no-store",
}


def client_ip(scope: Scope) -> str:
    """The peer address. X-Forwarded-For is not trusted by default."""
    client = scope.get("client")
    if client and client[0]:
        return str(client[0])
    return "unknown"


class RequestContextMiddleware:
    """Assigns a request id, exposes it to handlers, adds response headers."""

    def __init__(
        self, app: ASGIApp, *, enable_hsts: bool = False, enable_security_headers: bool = True
    ) -> None:
        self.app = app
        self.enable_hsts = enable_hsts
        self.enable_security_headers = enable_security_headers

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        incoming = headers.get(REQUEST_ID_HEADER)
        request_id = incoming if _looks_like_id(incoming) else str(uuid.uuid4())
        scope.setdefault("state", {})
        scope["state"]["request_id"] = request_id
        scope["state"]["client_ip"] = client_ip(scope)

        started = time.perf_counter()
        status_holder = {"status": 500}

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                status_holder["status"] = message["status"]
                mutable = MutableHeaders(scope=message)
                mutable[REQUEST_ID_HEADER] = request_id
                if self.enable_security_headers:
                    for name, value in SECURITY_HEADERS.items():
                        mutable.setdefault(name, value)
                if self.enable_hsts:
                    mutable.setdefault(
                        "Strict-Transport-Security", "max-age=31536000; includeSubDomains"
                    )
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            duration_ms = (time.perf_counter() - started) * 1000
            logger.info(
                "request method=%s path=%s status=%s duration_ms=%.1f request_id=%s",
                scope.get("method"),
                scope.get("path"),
                status_holder["status"],
                duration_ms,
                request_id,
            )


def _looks_like_id(value: str | None) -> bool:
    if not value or len(value) > 64:
        return False
    return all(char.isalnum() or char in "-_" for char in value)


class BodySizeLimitMiddleware:
    """Rejects bodies larger than MAX_BODY_BYTES, both by header and by stream."""

    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = Headers(scope=scope)
        declared = headers.get("content-length")
        if declared is not None:
            try:
                if int(declared) > self.max_bytes:
                    await self._reject(scope, send)
                    return
            except ValueError:
                await self._reject(scope, send)
                return

        received = 0

        async def receive_wrapper() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise _BodyTooLarge
            return message

        try:
            await self.app(scope, receive_wrapper, send)
        except _BodyTooLarge:
            await self._reject(scope, send)

    async def _reject(self, scope: Scope, send: Send) -> None:
        request_id = scope.get("state", {}).get("request_id", "-")
        response = JSONResponse(
            status_code=413,
            content=error_body(
                "payload_too_large",
                f"Request body exceeds {self.max_bytes} bytes.",
                request_id,
            ),
        )
        await response(scope, _empty_receive, send)


class _BodyTooLarge(Exception):
    pass


async def _empty_receive() -> Message:  # pragma: no cover - helper
    return {"type": "http.request", "body": b"", "more_body": False}
