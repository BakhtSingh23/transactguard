"""API1, API3 (excessive data), API6, API7 and API8 (injection)."""

from __future__ import annotations

import uuid

from app.scanner.checks.base import Check
from app.scanner.context import CheckOutcome, ScanContext

TEST_CARD = "4242424242424242"


async def _payment_method(context: ScanContext, role: str) -> str | None:
    response = await context.request(
        "POST",
        "/api/v1/payment-methods",
        role=role,
        json_body={
            "card_number": TEST_CARD,
            "exp_month": 12,
            "exp_year": 2030,
            "holder": "Scanner Probe",
        },
    )
    if response.status_code not in (200, 201):
        return None
    return response.json().get("id")


async def _payment(context: ScanContext, role: str, amount: int = 1500) -> dict | None:
    method_id = await _payment_method(context, role)
    if not method_id:
        return None
    response = await context.request(
        "POST",
        "/api/v1/payments",
        role=role,
        headers={"Idempotency-Key": f"scan-{uuid.uuid4().hex}"},
        json_body={
            "amount": amount,
            "currency": "INR",
            "payment_method_id": method_id,
            "description": "scanner probe payment",
        },
    )
    if response.status_code not in (200, 201):
        return None
    return response.json()


class BolaCheck(Check):
    id = "bola.cross_merchant_payment"
    requires = ("merchant_a", "merchant_b")
    title = "Broken object level authorisation: another merchant's payment is readable"
    owasp_category = "API1:2023"
    severity = "critical"
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N"
    description = (
        "A payment belonging to merchant A was returned to a token belonging to "
        "merchant B. Object-level authorisation is missing on the payment detail route."
    )
    remediation = (
        "Scope every query on merchant data by the caller's merchant id, and answer 404 "
        "for objects outside that scope."
    )

    async def run(self, context: ScanContext) -> list[CheckOutcome]:
        if "merchant_a" not in context.tokens or "merchant_b" not in context.tokens:
            return []
        payment = await _payment(context, "merchant_a")
        if not payment:
            return []
        response = await context.request(
            "GET", f"/api/v1/payments/{payment['id']}", role="merchant_b"
        )
        if response.status_code != 200:
            return []
        body = response.json()
        return [
            self.outcome(
                context,
                endpoint="/api/v1/payments/{payment_id}",
                method="GET",
                parameter="payment_id",
                request=context.exchanges[-1].request_text,
                response=context.exchanges[-1].response_text,
                steps=[
                    "Sign in as merchant A and create a payment.",
                    "Sign in as merchant B and request merchant A's payment by id.",
                ],
                expected="404 Not Found: the object belongs to another merchant.",
                actual=f"200 OK returned payment {body.get('id')} with amount {body.get('amount')}.",
                curl=context.curl("GET", f"/api/v1/payments/{payment['id']}", role="merchant_b"),
            )
        ]


class ExcessiveDataExposureCheck(Check):
    id = "data.excessive_exposure"
    requires = ("merchant_a",)
    title = "Excessive data exposure: tokenisation returns the decrypted holder name"
    owasp_category = "API3:2023"
    severity = "high"
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
    description = (
        "The payment-method creation response included data the client does not need, "
        "including the decrypted cardholder name and internal key metadata."
    )
    remediation = "Return only the fields the client needs; never echo decrypted personal data."

    async def run(self, context: ScanContext) -> list[CheckOutcome]:
        if "merchant_a" not in context.tokens:
            return []
        response = await context.request(
            "POST",
            "/api/v1/payment-methods",
            role="merchant_a",
            json_body={
                "card_number": TEST_CARD,
                "exp_month": 12,
                "exp_year": 2030,
                "holder": "Scanner Probe",
            },
        )
        if response.status_code not in (200, 201):
            return []
        body = response.json()
        leaked = [
            key
            for key in ("holder", "holder_enc", "holder_key_version", "merchant_id")
            if key in body
        ]
        if "holder" not in leaked:
            return []
        return [
            self.outcome(
                context,
                endpoint="/api/v1/payment-methods",
                method="POST",
                request=context.exchanges[-1].request_text,
                response=context.exchanges[-1].response_text,
                steps=[
                    "Tokenise a test card.",
                    "Inspect the response for fields the client never needs.",
                ],
                expected="Only id, token, brand, last4, expiry and created_at.",
                actual=f"Response also contains: {', '.join(sorted(leaked))}.",
                curl=context.curl(
                    "POST",
                    "/api/v1/payment-methods",
                    body={
                        "card_number": TEST_CARD,
                        "exp_month": 12,
                        "exp_year": 2030,
                        "holder": "Scanner Probe",
                    },
                    role="merchant_a",
                ),
            )
        ]


class RefundReplayCheck(Check):
    id = "payments.refund_replay"
    requires = ("merchant_a",)
    title = "Idempotency is ignored: a replayed refund is applied twice"
    owasp_category = "API6:2023"
    severity = "high"
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N"
    description = (
        "Sending the same refund twice with one Idempotency-Key produced two refunds, so "
        "a retried request moves money twice."
    )
    remediation = (
        "Store (merchant, key, request hash) under a unique constraint and replay the "
        "stored response instead of repeating the work."
    )

    async def run(self, context: ScanContext) -> list[CheckOutcome]:
        if "merchant_a" not in context.tokens:
            return []
        payment = await _payment(context, "merchant_a", amount=1000)
        if not payment:
            return []
        captured = await context.request(
            "POST",
            f"/api/v1/payments/{payment['id']}/capture",
            role="merchant_a",
            headers={"Idempotency-Key": f"scan-cap-{uuid.uuid4().hex}"},
        )
        if captured.status_code != 200:
            return []

        key = f"scan-refund-{uuid.uuid4().hex}"
        body = {"amount": 100, "reason": "scanner replay probe"}
        first = await context.request(
            "POST",
            f"/api/v1/payments/{payment['id']}/refunds",
            role="merchant_a",
            headers={"Idempotency-Key": key},
            json_body=body,
        )
        second = await context.request(
            "POST",
            f"/api/v1/payments/{payment['id']}/refunds",
            role="merchant_a",
            headers={"Idempotency-Key": key},
            json_body=body,
        )
        if first.status_code != 201 or second.status_code != 201:
            return []
        first_id = (first.json().get("refund") or {}).get("id")
        second_id = (second.json().get("refund") or {}).get("id")
        if first_id == second_id:
            return []
        return [
            self.outcome(
                context,
                endpoint="/api/v1/payments/{payment_id}/refunds",
                method="POST",
                parameter="Idempotency-Key",
                request=context.exchanges[-1].request_text,
                response=context.exchanges[-1].response_text,
                steps=[
                    "Create and capture a payment.",
                    "POST a refund with Idempotency-Key K.",
                    "Repeat the identical refund with the same key K.",
                ],
                expected="The second request replays the first response; no second refund exists.",
                actual=(
                    f"Two refunds were created ({first_id} and {second_id}); "
                    f"refunded_amount is now {second.json().get('refunded_amount')}."
                ),
                curl=context.curl(
                    "POST",
                    f"/api/v1/payments/{payment['id']}/refunds",
                    body=body,
                    role="merchant_a",
                ),
            )
        ]


class SsrfCheck(Check):
    id = "webhooks.ssrf"
    requires = ("merchant_a",)
    title = "Server-side request forgery: a webhook to an internal address is accepted"
    owasp_category = "API7:2023"
    severity = "high"
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N"
    description = (
        "A webhook endpoint pointing at a blocked internal address was accepted, so the "
        "delivery worker can be aimed at internal services."
    )
    remediation = (
        "Allowlist destination hosts, refuse IP literals, re-resolve before connecting and "
        "never follow redirects."
    )

    INTERNAL_URLS = (
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8000/api/v1/users",
        "http://lab_db:5432/",
    )

    async def run(self, context: ScanContext) -> list[CheckOutcome]:
        if "merchant_a" not in context.tokens:
            return []
        for url in self.INTERNAL_URLS:
            body = {"url": url, "events": ["payment.captured"]}
            response = await context.request(
                "POST", "/api/v1/webhook-endpoints", role="merchant_a", json_body=body
            )
            if response.status_code in (200, 201):
                return [
                    self.outcome(
                        context,
                        endpoint="/api/v1/webhook-endpoints",
                        method="POST",
                        parameter="url",
                        request=context.exchanges[-1].request_text,
                        response=context.exchanges[-1].response_text,
                        steps=[
                            "Create a webhook endpoint whose URL points at an internal address.",
                            "Observe that the endpoint is stored and would be called by the worker.",
                        ],
                        expected="422: the destination is not on the allowlist.",
                        actual=f"201 Created for {url}.",
                        curl=context.curl(
                            "POST", "/api/v1/webhook-endpoints", body=body, role="merchant_a"
                        ),
                    )
                ]
        return []


class SqlInjectionCheck(Check):
    id = "search.sql_injection"
    requires = ("merchant_a",)
    title = "SQL injection in payment search"
    owasp_category = "API8:2023"
    severity = "critical"
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N"
    description = (
        "A boolean probe changed the result set of the payment search, so the search term "
        "reaches the database as SQL rather than as a value."
    )
    remediation = "Use bound parameters for every value; never build SQL by concatenation."

    async def run(self, context: ScanContext) -> list[CheckOutcome]:
        if "merchant_a" not in context.tokens:
            return []
        baseline = await context.request(
            "GET", "/api/v1/payments/search?q=zzz-no-such-payment-zzz", role="merchant_a"
        )
        if baseline.status_code != 200 or "results" not in baseline.text:
            return []
        # A boolean probe: if the term is concatenated into SQL this matches every row.
        injected = await context.request(
            "GET", "/api/v1/payments/search?q=%27%20OR%20%271%27%3D%271", role="merchant_a"
        )
        if injected.status_code != 200:
            return []
        try:
            baseline_rows = baseline.json().get("results", [])
            injected_rows = injected.json().get("results", [])
        except ValueError:
            return []
        if len(injected_rows) <= len(baseline_rows):
            return []
        return [
            self.outcome(
                context,
                endpoint="/api/v1/payments/search",
                method="GET",
                parameter="q",
                request=context.exchanges[-1].request_text,
                response=context.exchanges[-1].response_text,
                steps=[
                    "Request a search term that matches nothing (baseline).",
                    "Request the term ' OR '1'='1 (boolean probe).",
                    "Compare the number of rows returned.",
                ],
                expected="The probe returns the same rows as a literal search for that text.",
                actual=(
                    f"Baseline returned {len(baseline_rows)} rows, the probe returned "
                    f"{len(injected_rows)}."
                ),
                curl=context.curl("GET", "/api/v1/payments/search?q=%27%20OR%20%271%27%3D%271", role="merchant_a"),
            )
        ]
