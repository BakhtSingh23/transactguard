"""A small client for the ZAP Automation Framework.

The scanner writes the plan with a real token, asks ZAP to run it, waits for it
to finish and reads the alerts back. Every call is bounded by a timeout, and a
ZAP failure is reported as a scan error, never as a clean result.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import Any

import httpx

logger = logging.getLogger("transactguard.zap")

DEFAULT_POLL_SECONDS = 5.0
DEFAULT_PLAN_TIMEOUT_SECONDS = 12 * 60


class ZapError(RuntimeError):
    """ZAP was unreachable, rejected the request, or failed the plan."""


@dataclass
class ZapAlert:
    plugin_id: str
    name: str
    risk: str
    confidence: str
    url: str
    method: str
    parameter: str
    evidence: str
    description: str
    solution: str
    reference: str
    cwe_id: str
    tags: dict[str, str]


def render_plan(path: str, token: str) -> str:
    """Read the plan template and drop the lab token in.

    The token is substituted into the YAML text, never into the file on disk.
    """
    with open(path, "r", encoding="utf-8") as handle:
        template = handle.read()
    return template.replace("${AUTH_TOKEN}", token)


class ZapClient:
    def __init__(
        self,
        base_url: str,
        api_key: str,
        *,
        client: httpx.AsyncClient | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self._client = client
        self._timeout = timeout

    async def _get(self, path: str, params: dict[str, Any] | None = None) -> Any:
        query = dict(params or {})
        if self.api_key:
            query["apikey"] = self.api_key
        client = self._client or httpx.AsyncClient(timeout=self._timeout)
        owned = self._client is None
        try:
            response = await client.get(f"{self.base_url}{path}", params=query)
        except httpx.HTTPError as exc:
            raise ZapError(f"ZAP unreachable: {type(exc).__name__}") from exc
        finally:
            if owned:
                await client.aclose()
        if response.status_code != 200:
            raise ZapError(f"ZAP returned {response.status_code} for {path}")
        try:
            return response.json()
        except ValueError as exc:
            raise ZapError(f"ZAP returned a non-JSON body for {path}") from exc

    async def version(self) -> str:
        payload = await self._get("/JSON/core/view/version/")
        return str(payload.get("version", "unknown"))

    async def run_plan(self, plan_yaml: str) -> str:
        """Start an automation plan. Returns the plan id."""
        client = self._client or httpx.AsyncClient(timeout=self._timeout)
        owned = self._client is None
        try:
            response = await client.post(
                f"{self.base_url}/JSON/automation/action/runPlan/",
                params={"apikey": self.api_key} if self.api_key else None,
                files={"file": ("plan.yaml", plan_yaml.encode("utf-8"), "application/x-yaml")},
            )
        except httpx.HTTPError as exc:
            raise ZapError(f"ZAP unreachable: {type(exc).__name__}") from exc
        finally:
            if owned:
                await client.aclose()
        if response.status_code != 200:
            raise ZapError(f"ZAP rejected the plan with {response.status_code}")
        payload = response.json()
        plan_id = payload.get("planId") or payload.get("id")
        if not plan_id:
            raise ZapError("ZAP did not return a plan id")
        return str(plan_id)

    async def plan_progress(self, plan_id: str) -> dict[str, Any]:
        payload = await self._get("/JSON/automation/view/planProgress/", {"planId": plan_id})
        return payload if isinstance(payload, dict) else {}

    async def wait_for_plan(
        self,
        plan_id: str,
        *,
        poll_seconds: float = DEFAULT_POLL_SECONDS,
        timeout_seconds: float = DEFAULT_PLAN_TIMEOUT_SECONDS,
    ) -> dict[str, Any]:
        waited = 0.0
        while waited < timeout_seconds:
            progress = await self.plan_progress(plan_id)
            if progress.get("finished") in ("true", True):
                if progress.get("error"):
                    raise ZapError(f"plan failed: {progress['error']}")
                return progress
            await asyncio.sleep(poll_seconds)
            waited += poll_seconds
        raise ZapError(f"plan {plan_id} did not finish within {timeout_seconds:.0f}s")

    async def alerts(self, base_url: str | None = None) -> list[ZapAlert]:
        params = {"baseurl": base_url} if base_url else None
        payload = await self._get("/JSON/alert/view/alerts/", params)
        alerts = []
        for item in payload.get("alerts", []) or []:
            alerts.append(
                ZapAlert(
                    plugin_id=str(item.get("pluginId", "")),
                    name=str(item.get("name") or item.get("alert") or "ZAP alert"),
                    risk=str(item.get("risk") or item.get("riskdesc") or "informational"),
                    confidence=str(item.get("confidence", "")),
                    url=str(item.get("url", "")),
                    method=str(item.get("method", "")),
                    parameter=str(item.get("param", "")),
                    evidence=str(item.get("evidence", ""))[:2000],
                    description=str(item.get("description", ""))[:4000],
                    solution=str(item.get("solution", ""))[:4000],
                    reference=str(item.get("reference", ""))[:2000],
                    cwe_id=str(item.get("cweid", "")),
                    tags=item.get("tags") or {},
                )
            )
        return alerts
