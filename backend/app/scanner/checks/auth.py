"""API2, API3 (mass assignment), API4 and API5."""

from __future__ import annotations

import time
import uuid

import jwt as pyjwt

from app.scanner.checks.base import Check
from app.scanner.context import MAX_BURST_REQUESTS, CheckOutcome, ScanContext

ADMIN_ROLES = {"admin", "analyst", "auditor"}


class BrokenAuthCheck(Check):
    id = "auth.token_validation"
    requires = ("merchant_a",)
    title = "Broken authentication: tampered, unsigned or expired tokens are accepted"
    owasp_category = "API2:2023"
    severity = "critical"
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
    description = (
        "The target accepted at least one token it should have rejected: a token with a "
        "stripped signature, an alg=none token, a token signed with the wrong key, or an "
        "expired token."
    )
    remediation = (
        "Pin the algorithm on verify, check the signature, and require issuer, audience, "
        "expiry and a token id."
    )

    async def run(self, context: ScanContext) -> list[CheckOutcome]:
        token = context.tokens.get("merchant_a")
        if not token:
            return []
        claims = pyjwt.decode(token, options={"verify_signature": False})
        findings: list[CheckOutcome] = []

        attempts: list[tuple[str, str]] = []
        header, payload, signature = token.split(".")
        attempts.append(("signature stripped", f"{header}.{payload}."))
        attempts.append(("signature replaced", f"{header}.{payload}.{'A' * len(signature)}"))
        attempts.append(
            (
                "alg=none",
                pyjwt.encode(
                    {**claims, "exp": int(time.time()) + 600}, key="", algorithm="none"
                ),
            )
        )
        attempts.append(
            (
                "wrong signing key",
                pyjwt.encode(
                    {**claims, "exp": int(time.time()) + 600},
                    key="not-the-server-secret-not-the-server-secret",
                    algorithm="HS256",
                ),
            )
        )
        attempts.append(
            (
                "expired token",
                pyjwt.encode(
                    {**claims, "exp": int(time.time()) - 60},
                    key="not-the-server-secret-not-the-server-secret",
                    algorithm="HS256",
                ),
            )
        )

        for label, forged in attempts:
            response = await context.request("GET", "/api/v1/auth/me", token=forged)
            if response.status_code == 200:
                findings.append(
                    self.outcome(
                        context,
                        endpoint="/api/v1/auth/me",
                        method="GET",
                        parameter="Authorization",
                        request=context.exchanges[-1].request_text,
                        response=context.exchanges[-1].response_text,
                        steps=[
                            "Sign in as a merchant user and take the access token.",
                            f"Build a token with the {label}.",
                            "Call GET /api/v1/auth/me with the forged token.",
                        ],
                        expected="401 Unauthorized for every forged token.",
                        actual=f"200 OK accepted a token with the {label}.",
                        curl=context.curl("GET", "/api/v1/auth/me", role="forged"),
                    )
                )
                break
        return findings


class MassAssignmentCheck(Check):
    id = "auth.mass_assignment"
    title = "Mass assignment: registration accepts a client-supplied role"
    owasp_category = "API3:2023"
    severity = "high"
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
    description = (
        "POST /api/v1/auth/register honoured a role sent by the client, so a "
        "self-registered account can be created with elevated privileges."
    )
    remediation = (
        "Forbid unknown fields on request models and set privileged fields server-side."
    )

    async def run(self, context: ScanContext) -> list[CheckOutcome]:
        email = f"mass-assign-{uuid.uuid4().hex[:8]}@scanner.test"
        body = {
            "merchant_name": "Scanner Probe",
            "email": email,
            "password": "scanner-probe-password",
            "role": "admin",
        }
        response = await context.request("POST", "/api/v1/auth/register", json_body=body)
        if response.status_code not in (200, 201):
            return []
        role = (response.json().get("user") or {}).get("role")
        if role not in ADMIN_ROLES:
            return []
        return [
            self.outcome(
                context,
                endpoint="/api/v1/auth/register",
                method="POST",
                parameter="role",
                request=context.exchanges[-1].request_text,
                response=context.exchanges[-1].response_text,
                steps=[
                    "Send a registration request that includes \"role\": \"admin\".",
                    "Read the created user's role from the response.",
                ],
                expected="The server sets the role and ignores or rejects a client-supplied one.",
                actual=f"The created account has role {role!r}.",
                curl=context.curl("POST", "/api/v1/auth/register", body=body),
            )
        ]


class MissingRateLimitCheck(Check):
    id = "auth.missing_rate_limit"
    title = "Missing rate limit on login"
    owasp_category = "API4:2023"
    severity = "medium"
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:L"
    description = (
        "A capped burst of failed logins was never rate limited, so passwords can be "
        "guessed at speed."
    )
    remediation = (
        "Apply a token bucket per IP and per account on login and return 429 with "
        "Retry-After."
    )

    async def run(self, context: ScanContext) -> list[CheckOutcome]:
        email, _password = context.credentials.get("merchant_a", ("probe@scanner.test", ""))
        statuses = []
        # At most 20 requests: the burst stays inside the specification's cap.
        for _ in range(min(MAX_BURST_REQUESTS, 20)):
            response = await context.request(
                "POST",
                "/api/v1/auth/login",
                json_body={"email": email, "password": "definitely-wrong-password"},
            )
            statuses.append(response.status_code)
        if 429 in statuses:
            return []
        return [
            self.outcome(
                context,
                endpoint="/api/v1/auth/login",
                method="POST",
                parameter="password",
                request=context.exchanges[-1].request_text,
                response=context.exchanges[-1].response_text,
                steps=[
                    f"Send {len(statuses)} failed login attempts for one account.",
                    "Watch for a 429 with a Retry-After header.",
                ],
                expected="429 Too Many Requests once the limit is reached.",
                actual=f"No 429 in {len(statuses)} attempts; statuses were {sorted(set(statuses))}.",
                curl=context.curl(
                    "POST",
                    "/api/v1/auth/login",
                    body={"email": email, "password": "definitely-wrong-password"},
                ),
            )
        ]


class FunctionLevelAccessCheck(Check):
    id = "auth.function_level_access"
    requires = ("merchant_a", "merchant_staff")
    title = "Broken function level authorisation: a merchant role reaches admin routes"
    owasp_category = "API5:2023"
    severity = "critical"
    cvss_vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"
    description = (
        "A merchant-scoped token was allowed to call routes reserved for platform roles."
    )
    remediation = "Enforce one permission map in a dependency that denies by default."

    # A merchant owner may legitimately list its own users, so that probe is
    # only sent as staff. The other routes are denied to every merchant role.
    PROBES = (
        ("merchant_staff", "GET", "/api/v1/users", "user management"),
        ("merchant_staff", "GET", "/api/v1/audit-logs", "the audit log"),
        ("merchant_a", "GET", "/api/v1/audit-logs", "the audit log"),
        ("merchant_staff", "GET", "/api/v1/scan-targets", "the scan target list"),
        ("merchant_a", "GET", "/api/v1/scan-targets", "the scan target list"),
    )

    async def run(self, context: ScanContext) -> list[CheckOutcome]:
        findings: list[CheckOutcome] = []
        for role, method, path, label in self.PROBES:
            if role not in context.tokens:
                continue
            if True:
                response = await context.request(method, path, role=role)
                if response.status_code == 200:
                    findings.append(
                        self.outcome(
                            context,
                            endpoint=path,
                            method=method,
                            request=context.exchanges[-1].request_text,
                            response=context.exchanges[-1].response_text,
                            steps=[
                                f"Sign in as {role.replace('_', ' ')}.",
                                f"Call {method} {path} ({label}).",
                            ],
                            expected="403 Forbidden for a merchant-scoped role.",
                            actual=f"200 OK returned {label}.",
                            curl=context.curl(method, path, role=role),
                        )
                    )
                    return findings
        return findings
