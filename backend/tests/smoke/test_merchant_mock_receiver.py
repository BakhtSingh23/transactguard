"""merchant_mock, the webhook receiver, tested in-process.

The module is loaded from merchant_mock/main.py so the container code and this
test cannot drift apart.
"""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import json
import time
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

REPO_ROOT = Path(__file__).resolve().parents[3]
MODULE_PATH = REPO_ROOT / "merchant_mock" / "main.py"
SECRET = "mock-receiver-test-secret"

BODY = json.dumps(
    {"id": "evt_1", "type": "payment.captured"}, sort_keys=True, separators=(",", ":")
).encode()


def load_module(monkeypatch, secret: str = SECRET, fail_first_n: int = 0):
    monkeypatch.setenv("MOCK_WEBHOOK_SECRET", secret)
    monkeypatch.setenv("MOCK_FAIL_FIRST_N", str(fail_first_n))
    spec = importlib.util.spec_from_file_location("merchant_mock_main_under_test", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def signature(secret: str, timestamp: int, body: bytes = BODY) -> str:
    digest = hmac.new(secret.encode(), f"{timestamp}.".encode() + body, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={digest}"


async def post(module, *, header: str | None, body: bytes = BODY, event_id: str = "evt_1"):
    transport = ASGITransport(app=module.app)
    async with AsyncClient(transport=transport, base_url="http://mock") as client:
        headers = {"X-TG-Event-Id": event_id, "X-TG-Event-Type": "payment.captured"}
        if header is not None:
            headers["X-TG-Signature"] = header
        return await client.post("/webhooks/demo", content=body, headers=headers)


async def test_health(monkeypatch):
    module = load_module(monkeypatch)
    transport = ASGITransport(app=module.app)
    async with AsyncClient(transport=transport, base_url="http://mock") as client:
        response = await client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


async def test_valid_signature_is_accepted(monkeypatch):
    module = load_module(monkeypatch)
    response = await post(module, header=signature(SECRET, int(time.time())))
    assert response.status_code == 200
    assert response.json() == {"ok": True}

    transport = ASGITransport(app=module.app)
    async with AsyncClient(transport=transport, base_url="http://mock") as client:
        received = await client.get("/received")
    assert received.json()["count"] == 1
    assert received.json()["events"][0]["event_type"] == "payment.captured"


async def test_repeated_event_id_is_ignored(monkeypatch):
    module = load_module(monkeypatch)
    now = int(time.time())
    first = await post(module, header=signature(SECRET, now), event_id="evt_same")
    second = await post(module, header=signature(SECRET, now), event_id="evt_same")
    assert first.status_code == second.status_code == 200
    assert second.json()["duplicate"] is True

    transport = ASGITransport(app=module.app)
    async with AsyncClient(transport=transport, base_url="http://mock") as client:
        assert (await client.get("/received")).json()["count"] == 1


async def test_tampered_body_is_rejected(monkeypatch):
    module = load_module(monkeypatch)
    response = await post(module, header=signature(SECRET, int(time.time())), body=BODY + b" ")
    assert response.status_code == 400
    assert response.json()["reason"] == "signature_mismatch"


async def test_wrong_secret_is_rejected(monkeypatch):
    module = load_module(monkeypatch)
    response = await post(module, header=signature("not-the-secret", int(time.time())))
    assert response.status_code == 400
    assert response.json()["reason"] == "signature_mismatch"


async def test_old_timestamp_is_rejected(monkeypatch):
    module = load_module(monkeypatch)
    response = await post(module, header=signature(SECRET, int(time.time()) - 400))
    assert response.status_code == 400
    assert response.json()["reason"] == "timestamp_out_of_tolerance"


async def test_missing_signature_is_rejected(monkeypatch):
    module = load_module(monkeypatch)
    response = await post(module, header=None)
    assert response.status_code == 400
    assert response.json()["reason"] == "missing_signature"


async def test_configured_failures_then_success(monkeypatch):
    """Regression: the failure counter used to raise UnboundLocalError."""
    module = load_module(monkeypatch, fail_first_n=2)
    now = int(time.time())
    first = await post(module, header=signature(SECRET, now), event_id="evt_f1")
    second = await post(module, header=signature(SECRET, now), event_id="evt_f2")
    third = await post(module, header=signature(SECRET, now), event_id="evt_f3")
    assert first.status_code == 500
    assert second.status_code == 500
    assert third.status_code == 200
