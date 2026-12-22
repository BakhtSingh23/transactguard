"""The ZAP client, exercised against a stubbed HTTP transport."""

from __future__ import annotations

import httpx
import pytest

from app.scanner.zap_client import ZapClient, ZapError, render_plan


def _client(handler) -> ZapClient:
    transport = httpx.MockTransport(handler)
    return ZapClient("http://zap:8090", "test-api-key", client=httpx.AsyncClient(transport=transport))


async def test_version():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/JSON/core/view/version/"
        assert request.url.params["apikey"] == "test-api-key"
        return httpx.Response(200, json={"version": "2.15.0"})

    assert await _client(handler).version() == "2.15.0"


async def test_run_plan_posts_the_yaml_and_returns_the_plan_id():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["path"] = request.url.path
        captured["body"] = request.content
        return httpx.Response(200, json={"planId": "plan-42"})

    plan_id = await _client(handler).run_plan("env:\n  contexts: []\n")
    assert plan_id == "plan-42"
    assert captured["path"] == "/JSON/automation/action/runPlan/"
    assert b"contexts" in captured["body"]


async def test_run_plan_rejects_a_missing_plan_id():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"ok": True})

    with pytest.raises(ZapError):
        await _client(handler).run_plan("env: {}")


async def test_wait_for_plan_finishes():
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] < 2:
            return httpx.Response(200, json={"finished": "false", "error": ""})
        return httpx.Response(200, json={"finished": "true", "error": ""})

    progress = await _client(handler).wait_for_plan("plan-1", poll_seconds=0.01)
    assert progress["finished"] == "true"


async def test_wait_for_plan_reports_a_failed_plan():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"finished": "true", "error": "active scan failed"})

    with pytest.raises(ZapError) as exc:
        await _client(handler).wait_for_plan("plan-1", poll_seconds=0.01)
    assert "active scan failed" in str(exc.value)


async def test_wait_for_plan_times_out():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"finished": "false"})

    with pytest.raises(ZapError) as exc:
        await _client(handler).wait_for_plan("plan-1", poll_seconds=0.01, timeout_seconds=0.03)
    assert "did not finish" in str(exc.value)


async def test_alerts_are_parsed():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "alerts": [
                    {
                        "pluginId": "40018",
                        "name": "SQL Injection",
                        "risk": "High",
                        "confidence": "Medium",
                        "url": "http://lab_api:8000/api/v1/payments/search",
                        "method": "GET",
                        "param": "q",
                        "evidence": "syntax error",
                        "description": "desc",
                        "solution": "fix",
                        "reference": "ref",
                        "cweid": "89",
                        "tags": {"OWASP_2021_A03": "x"},
                    }
                ]
            },
        )

    alerts = await _client(handler).alerts()
    assert len(alerts) == 1
    assert alerts[0].plugin_id == "40018"
    assert alerts[0].cwe_id == "89"
    assert alerts[0].tags["OWASP_2021_A03"] == "x"


async def test_unreachable_zap_is_a_zap_error():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    with pytest.raises(ZapError) as exc:
        await _client(handler).version()
    assert "unreachable" in str(exc.value)


async def test_non_200_is_a_zap_error():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={})

    with pytest.raises(ZapError):
        await _client(handler).version()


def test_render_plan_substitutes_the_token(tmp_path):
    plan = tmp_path / "plan.yaml"
    plan.write_text("replacementString: \"Bearer ${AUTH_TOKEN}\"\n", encoding="utf-8")
    rendered = render_plan(str(plan), "a-real-token")
    assert "a-real-token" in rendered
    assert "${AUTH_TOKEN}" not in rendered


def test_shipped_plan_is_valid_yaml_and_has_the_required_jobs():
    import yaml

    with open("/downloads/transactguard/zap/automation-plan.yaml", encoding="utf-8") as handle:
        plan = yaml.safe_load(handle)
    job_types = [job["type"] for job in plan["jobs"]]
    assert job_types == [
        "openapi",
        "replacer",
        "passiveScan-config",
        "passiveScan-wait",
        "activeScan",
        "report",
    ]
    assert plan["env"]["contexts"][0]["urls"] == ["http://lab_api:8000"]
    replacer = next(job for job in plan["jobs"] if job["type"] == "replacer")
    assert "${AUTH_TOKEN}" in replacer["parameters"]["rules"][0]["replacementString"]
