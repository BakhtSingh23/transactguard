"""The twelve deliberate flaws of the lab target.

One registry is the single source of truth: the lab switches read it, the main
app refuses to start if any switch is on outside APP_MODE=lab, and the scanner's
check metadata (title, OWASP category, severity, remediation) comes from here so
a finding can never disagree with the flaw it describes.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Flaw:
    switch: str
    check_id: str
    title: str
    owasp_category: str
    severity: str
    cvss_vector: str
    description: str
    remediation: str


FLAWS: tuple[Flaw, ...] = (
    Flaw(
        switch="FLAW_BOLA",
        check_id="bola.cross_merchant_payment",
        title="Broken object level authorisation: another merchant's payment is readable",
        owasp_category="API1:2023",
        severity="critical",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:N/A:N",
        description=(
            "GET /api/v1/payments/{id} returns any payment by ID without checking that "
            "the caller's merchant owns it. One merchant can read another merchant's "
            "amounts, currencies and state."
        ),
        remediation=(
            "Scope every query on merchant data by the caller's merchant ID, and return "
            "404 (not 403) for objects outside that scope."
        ),
    ),
    Flaw(
        switch="FLAW_JWT",
        check_id="auth.token_validation",
        title="Broken authentication: tampered and unsigned tokens are accepted",
        owasp_category="API2:2023",
        severity="critical",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        description=(
            "The token verifier does not check the signature or the algorithm, so a "
            "forged token with any role is accepted."
        ),
        remediation=(
            "Pin the algorithm, verify the signature, and require issuer, audience, "
            "expiry and a token id on every request."
        ),
    ),
    Flaw(
        switch="FLAW_MASS_ASSIGN",
        check_id="auth.mass_assignment",
        title="Mass assignment: registration accepts a client-supplied role",
        owasp_category="API3:2023",
        severity="high",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        description=(
            "POST /api/v1/auth/register stores the role sent in the request body, so a "
            "self-registered account can become admin."
        ),
        remediation=(
            "Forbid unknown fields on every request model and set privileged fields "
            "server-side only."
        ),
    ),
    Flaw(
        switch="FLAW_DATA_EXPOSURE",
        check_id="data.excessive_exposure",
        title="Excessive data exposure: tokenisation returns the holder name and card metadata",
        owasp_category="API3:2023",
        severity="high",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        description=(
            "POST /api/v1/payment-methods echoes the decrypted holder name and internal "
            "key version, data the client does not need."
        ),
        remediation=(
            "Return only the fields the client needs. Never return decrypted personal "
            "data in a creation response."
        ),
    ),
    Flaw(
        switch="FLAW_NO_RATE_LIMIT",
        check_id="auth.missing_rate_limit",
        title="Missing rate limit on login",
        owasp_category="API4:2023",
        severity="medium",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:L",
        description=(
            "POST /api/v1/auth/login accepts an unlimited number of attempts, so "
            "passwords can be guessed at speed."
        ),
        remediation="Apply a token bucket per IP and per account, and return 429 with Retry-After.",
    ),
    Flaw(
        switch="FLAW_BFLA",
        check_id="auth.function_level_access",
        title="Broken function level authorisation: merchant roles reach admin routes",
        owasp_category="API5:2023",
        severity="critical",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        description=(
            "Permission checks are skipped, so a merchant staff account can list users "
            "and read the audit log."
        ),
        remediation="Enforce one permission map in a dependency that denies by default.",
    ),
    Flaw(
        switch="FLAW_NO_IDEMPOTENCY",
        check_id="payments.refund_replay",
        title="Idempotency is ignored: a repeated refund is charged twice",
        owasp_category="API6:2023",
        severity="high",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
        description=(
            "Replaying a refund with the same Idempotency-Key refunds the payment again, "
            "so a retried request moves money twice."
        ),
        remediation=(
            "Store (merchant, key, request hash) under a unique constraint and replay the "
            "stored response instead of doing the work twice."
        ),
    ),
    Flaw(
        switch="FLAW_SSRF",
        check_id="webhooks.ssrf",
        title="Server-side request forgery: any webhook URL is accepted",
        owasp_category="API7:2023",
        severity="high",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N",
        description=(
            "POST /api/v1/webhook-endpoints accepts any URL, including internal "
            "addresses, and the worker will call it."
        ),
        remediation=(
            "Allowlist destination hosts, refuse IP literals, re-resolve before connecting "
            "and never follow redirects."
        ),
    ),
    Flaw(
        switch="FLAW_SQLI",
        check_id="search.sql_injection",
        title="SQL injection in payment search",
        owasp_category="API8:2023",
        severity="critical",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:N",
        description=(
            "GET /api/v1/payments/search builds its query by string concatenation, so a "
            "quote in the search term changes the statement."
        ),
        remediation="Use bound parameters for every value, never string concatenation.",
    ),
    Flaw(
        switch="FLAW_MISCONFIG",
        check_id="config.misconfiguration",
        title="Security misconfiguration: permissive CORS, verbose errors, missing headers",
        owasp_category="API8:2023",
        severity="medium",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        description=(
            "The lab target answers any origin, leaks exception detail in error bodies "
            "and omits the hardening headers."
        ),
        remediation=(
            "Use an exact CORS allowlist, return a generic error body with a request id, "
            "and set the security headers on every response."
        ),
    ),
    Flaw(
        switch="FLAW_DEBUG_ROUTE",
        check_id="config.debug_route",
        title="Undocumented debug route exposes configuration",
        owasp_category="API9:2023",
        severity="low",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        description=(
            "GET /api/v1/debug/config returns build and configuration detail and is not "
            "part of the documented API."
        ),
        remediation="Do not ship debug routes. Remove them, or gate them behind an admin scope.",
    ),
    Flaw(
        switch="FLAW_WEBHOOK_UNSIGNED",
        check_id="webhooks.unsigned_event",
        title="Unsigned webhook events are accepted",
        owasp_category="API10:2023",
        severity="high",
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
        description=(
            "The lab receiver route accepts an event with no X-TG-Signature header, so "
            "anyone who can reach it can forge a payment event."
        ),
        remediation=(
            "Verify the HMAC signature in constant time, reject timestamps older than "
            "300 seconds and ignore repeated event IDs."
        ),
    ),
)

FLAWS_BY_SWITCH: dict[str, Flaw] = {flaw.switch: flaw for flaw in FLAWS}
FLAWS_BY_CHECK: dict[str, Flaw] = {flaw.check_id: flaw for flaw in FLAWS}
FLAW_SWITCHES: tuple[str, ...] = tuple(flaw.switch for flaw in FLAWS)


class FlawSet:
    """Which lab flaws are switched on for this process."""

    def __init__(self, enabled: set[str] | None = None) -> None:
        unknown = set(enabled or set()) - set(FLAW_SWITCHES)
        if unknown:
            raise ValueError(f"unknown flaw switch(es): {', '.join(sorted(unknown))}")
        self._enabled = frozenset(enabled or set())

    @property
    def enabled_switches(self) -> tuple[str, ...]:
        return tuple(sorted(self._enabled))

    def enabled(self, switch: str) -> bool:
        return switch in self._enabled

    def any_enabled(self) -> bool:
        return bool(self._enabled)

    @classmethod
    def from_settings(cls, settings) -> "FlawSet":
        return cls({switch for switch in FLAW_SWITCHES if getattr(settings, switch, False)})


DISABLED = FlawSet()
