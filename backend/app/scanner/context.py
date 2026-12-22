"""Everything a check needs: clients, tokens, a recorder and a request budget."""

from __future__ import annotations

import asyncio
import json
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from app.core.redaction import redact_text

MAX_REQUESTS_PER_SECOND = 10
MAX_BURST_REQUESTS = 20
REQUEST_TIMEOUT_SECONDS = 10.0
MAX_EVIDENCE_CHARS = 4000


@dataclass
class RecordedExchange:
    method: str
    path: str
    status_code: int | None
    request_text: str
    response_text: str
    duration_ms: float


@dataclass
class CheckOutcome:
    """What one check reports back."""

    check_id: str
    title: str
    owasp_category: str
    severity: str
    cvss_vector: str
    description: str
    remediation: str
    endpoint: str | None = None
    method: str | None = None
    parameter: str | None = None
    request: str | None = None
    response: str | None = None
    steps: list[str] = field(default_factory=list)
    expected: str | None = None
    actual: str | None = None
    curl: str | None = None


class RateGovernor:
    """Caps the scanner at 10 requests per second, whatever the check does."""

    def __init__(self, per_second: int = MAX_REQUESTS_PER_SECOND) -> None:
        self._interval = 1.0 / per_second
        self._next_at = 0.0
        self._lock = asyncio.Lock()
        self.count = 0

    async def wait(self) -> None:
        async with self._lock:
            now = time.monotonic()
            if self._next_at > now:
                await asyncio.sleep(self._next_at - now)
                now = time.monotonic()
            self._next_at = now + self._interval
            self.count += 1


class ScanContext:
    def __init__(
        self,
        *,
        target_id: str,
        base_url: str,
        client: httpx.AsyncClient,
        governor: RateGovernor | None = None,
    ) -> None:
        self.target_id = target_id
        self.base_url = base_url.rstrip("/")
        self.client = client
        self.governor = governor or RateGovernor()
        self.tokens: dict[str, str] = {}
        self.credentials: dict[str, tuple[str, str]] = {}
        self.exchanges: list[RecordedExchange] = []
        self.notes: dict[str, Any] = {}

    # ---- requests --------------------------------------------------------
    def url(self, path: str) -> str:
        return f"{self.base_url}{path}"

    async def request(
        self,
        method: str,
        path: str,
        *,
        role: str | None = None,
        token: str | None = None,
        json_body: Any = None,
        headers: dict[str, str] | None = None,
        data: bytes | None = None,
        record: bool = True,
    ) -> httpx.Response:
        await self.governor.wait()
        request_headers = dict(headers or {})
        bearer = token or (self.tokens.get(role) if role else None)
        if bearer:
            request_headers.setdefault("Authorization", f"Bearer {bearer}")
        if json_body is not None:
            request_headers.setdefault("Content-Type", "application/json")
        started = time.perf_counter()
        try:
            response = await self.client.request(
                method,
                self.url(path),
                json=json_body,
                content=data,
                headers=request_headers,
            )
        except httpx.HTTPError as exc:
            elapsed = (time.perf_counter() - started) * 1000
            if record:
                self._record(method, path, None, request_headers, json_body, data, f"transport error: {type(exc).__name__}", elapsed)
            raise
        elapsed = (time.perf_counter() - started) * 1000
        if record:
            self._record(method, path, response.status_code, request_headers, json_body, data, response.text, elapsed)
        return response

    def _record(
        self,
        method: str,
        path: str,
        status: int | None,
        headers: dict[str, str],
        json_body: Any,
        data: bytes | None,
        response_text: str,
        elapsed_ms: float,
    ) -> None:
        safe_headers = {
            key: ("[REDACTED]" if key.lower() in {"authorization", "cookie"} else value)
            for key, value in headers.items()
        }
        body = json.dumps(json_body, indent=2) if json_body is not None else (
            data.decode("utf-8", "replace") if data else ""
        )
        request_text = f"{method} {path}\n" + "\n".join(
            f"{key}: {value}" for key, value in safe_headers.items()
        )
        if body:
            request_text += f"\n\n{body}"
        self.exchanges.append(
            RecordedExchange(
                method=method,
                path=path,
                status_code=status,
                request_text=redact_text(request_text)[:MAX_EVIDENCE_CHARS],
                response_text=redact_text(response_text or "")[:MAX_EVIDENCE_CHARS],
                duration_ms=elapsed_ms,
            )
        )

    # ---- helpers ---------------------------------------------------------
    def curl(self, method: str, path: str, *, body: Any = None, role: str | None = None) -> str:
        parts = [f"curl -X {method} '{self.url(path)}'"]
        if role:
            parts.append(f"-H 'Authorization: Bearer <{role} token>'")
        if body is not None:
            parts.append("-H 'Content-Type: application/json'")
            parts.append(f"-d '{json.dumps(body, separators=(',', ':'))}'")
        return " ".join(parts)

    async def login(self, role: str, email: str, password: str) -> str | None:
        self.credentials[role] = (email, password)
        response = await self.request(
            "POST", "/api/v1/auth/login", json_body={"email": email, "password": password}, record=False
        )
        if response.status_code != 200:
            return None
        token = response.json().get("access_token")
        if token:
            self.tokens[role] = token
        return token
