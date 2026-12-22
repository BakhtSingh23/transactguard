"""API8 (misconfiguration), API9 (undocumented route) and API10 (unsigned webhook)."""

from __future__ import annotations

import uuid

from app.scanner.checks.base import Check
from app.scanner.context import CheckOutcome, ScanContext

REQUIRED_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": None,
    "Referrer-Policy": None,
}


class MisconfigurationCheck(Check):
    id = "config.misconfiguration"
    title = "Security misconfiguration: permissive CORS, missing headers or verbose errors"
    owasp_category = "API8:2023"
    severity = "medium"
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"
    description = (
        "The target answered with a permissive CORS policy, omitted hardening headers, or "
        "leaked exception detail in an error response."
    )
    remediation = (
        "Use an exact CORS allowlist, set the hardening headers on every response, and "
        "return a generic error body carrying only a request id."
    )

    async def run(self, context: ScanContext) -> list[CheckOutcome]:
        findings: list[CheckOutcome] = []

        health = await context.request("GET", "/health", headers={"Origin": "https://evil.scanner.test"})
        missing = [name for name in REQUIRED_HEADERS if name not in health.headers]
        wildcard = health.headers.get("access-control-allow-origin") == "*"
        if missing or wildcard:
            problems = []
            if wildcard:
                problems.append("CORS answered any origin with '*'")
            if missing:
                problems.append(f"missing headers: {', '.join(sorted(missing))}")
            findings.append(
                self.outcome(
                    context,
                    endpoint="/health",
                    method="GET",
                    request=context.exchanges[-1].request_text,
                    response=context.exchanges[-1].response_text,
                    steps=[
                        "Send a request with an attacker-controlled Origin header.",
                        "Inspect the CORS headers and the hardening headers.",
                    ],
                    expected="An exact CORS allowlist and the full set of hardening headers.",
                    actual="; ".join(problems) + ".",
                    curl=context.curl("GET", "/health"),
                )
            )

        error_probe = await context.request(
            "GET", "/api/v1/payments/not-a-uuid", role="merchant_a"
        )
        body = error_probe.text or ""
        leaky = any(
            marker in body.lower()
            for marker in ("traceback", "sqlalchemy", "file \"", "psycopg", "sqlite3.")
        )
        if leaky:
            findings.append(
                self.outcome(
                    context,
                    endpoint="/api/v1/payments/{payment_id}",
                    method="GET",
                    parameter="payment_id",
                    request=context.exchanges[-1].request_text,
                    response=context.exchanges[-1].response_text,
                    steps=[
                        "Send a malformed identifier to a route that reads the database.",
                        "Read the error body.",
                    ],
                    expected="A generic error envelope with a code, a message and a request id.",
                    actual="The error body contains internal exception or stack detail.",
                    curl=context.curl("GET", "/api/v1/payments/not-a-uuid", role="merchant_a"),
                )
            )
        return findings


class DebugRouteCheck(Check):
    id = "config.debug_route"
    title = "Undocumented debug route exposes configuration"
    owasp_category = "API9:2023"
    severity = "low"
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
    description = (
        "A route that is not part of the documented API answered with build and "
        "configuration detail."
    )
    remediation = "Do not ship debug routes; remove them or gate them behind an admin scope."

    PROBES = (
        "/api/v1/debug/config",
        "/api/v1/debug",
        "/api/v1/internal/config",
        "/debug/config",
    )

    async def run(self, context: ScanContext) -> list[CheckOutcome]:
        for path in self.PROBES:
            response = await context.request("GET", path)
            if response.status_code == 200:
                return [
                    self.outcome(
                        context,
                        endpoint=path,
                        method="GET",
                        request=context.exchanges[-1].request_text,
                        response=context.exchanges[-1].response_text,
                        steps=[
                            "Request a short list of old or debug paths.",
                            f"{path} answered with configuration detail.",
                        ],
                        expected="404 for every undocumented path.",
                        actual=f"200 OK from {path} with body: {response.text[:200]}",
                        curl=context.curl("GET", path),
                    )
                ]
        return []


class UnsignedWebhookCheck(Check):
    id = "webhooks.unsigned_event"
    title = "Unsigned webhook events are accepted"
    owasp_category = "API10:2023"
    severity = "high"
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N"
    description = (
        "A forged event with no X-TG-Signature header was accepted by the receiver, so "
        "anyone who can reach it can fabricate payment events."
    )
    remediation = (
        "Verify the HMAC signature in constant time, reject timestamps older than 300 "
        "seconds and ignore repeated event IDs."
    )

    RECEIVER_PATH = "/lab/webhooks/receive"

    async def run(self, context: ScanContext) -> list[CheckOutcome]:
        body = {
            "id": f"evt-forged-{uuid.uuid4().hex[:8]}",
            "type": "payment.captured",
            "data": {"payment_id": str(uuid.uuid4()), "amount": 999999, "currency": "INR"},
        }
        response = await context.request("POST", self.RECEIVER_PATH, json_body=body)
        if response.status_code != 200:
            return []
        try:
            accepted = response.json().get("verified") is False
        except ValueError:
            accepted = True
        if not accepted:
            return []
        return [
            self.outcome(
                context,
                endpoint=self.RECEIVER_PATH,
                method="POST",
                request=context.exchanges[-1].request_text,
                response=context.exchanges[-1].response_text,
                steps=[
                    "POST a fabricated payment event to the webhook receiver.",
                    "Send no X-TG-Signature header at all.",
                ],
                expected="400: a signature is required.",
                actual="200 OK accepted the unsigned event.",
                curl=context.curl("POST", self.RECEIVER_PATH, body=body),
            )
        ]
