# Decisions

Every place the specification left a choice open, and what was chosen. The rule
applied throughout: take the more secure option, and the simpler one when they
tie.

## Identity and sessions

1. **Client-sent `role` or `merchant_id` on registration is rejected, not ignored.**
   Every request schema sets `extra="forbid"`, so a mass-assignment attempt gets a
   422 naming the unknown field. Rejecting is louder and safer than silently
   dropping the field.
2. **A locked account returns the same 401 as a wrong password.** The message and
   code are identical (`invalid_credentials`), because the specification says login
   errors never reveal whether an email exists. The real reason (`locked`,
   `inactive`, `unknown_email`, `bad_password`) is written to the audit log instead.
   Trade-off: a locked user is not told they are locked. The lock expires in 15
   minutes either way.
3. **An unknown email still costs a real argon2 verification.** A dummy hash is
   computed once at first use, so timing does not distinguish an unknown email from
   a wrong password.
4. **The role used for authorisation comes from the database, not the token.** A
   demoted user loses access immediately instead of when their 15-minute token
   expires.
5. **The refresh cookie is scoped to `path=/api/v1/auth`.** It is only ever needed
   on `/auth/refresh` and `/auth/logout`, so it is not attached to every API call.
6. **Reuse of a rotated refresh token revokes the entire family and is audited**
   (`auth.refresh_reuse_detected`), per the specification.
7. **A merchant must keep at least one active owner.** Demoting or deactivating the
   last active `merchant_owner` is a 422, and an owner cannot deactivate themselves.
   Without this, a merchant can lock itself out of its own account permanently.

## Payments

8. **A full refund from `captured` goes straight to `refunded`.** The specification
   writes the progression as `captured → partially_refunded → refunded`; taken
   literally, a full refund would need two events. One call, one event, is simpler
   and the money is identical. `partially_refunded → partially_refunded` is allowed
   so further partial refunds work. Every other pair is a 409.
9. **The money invariant is a database CHECK constraint**, not only service code:
   `refunded_amount <= captured_amount <= amount`, plus `amount > 0`. The database
   is the last line of defence if a future code path forgets.
10. **`SELECT ... FOR UPDATE` on every capture, void and refund**, with a `version`
    column incremented on each change. Two concurrent refunds therefore serialise
    and the second sees the updated `refunded_amount`.
11. **CVV is accepted, validated (3-4 digits) and discarded.** It is never stored,
    never logged, never echoed. The schema field exists so a realistic client shape
    works.
12. **A payment method stores only brand, last4, expiry and an encrypted holder
    name.** The authorisation outcome is derived from brand + last4 on that record.
    A PAN is never reconstructed, not even in memory.
13. **Amounts are capped at 100,000,000 minor units** (1,000,000.00). A simulation
    has no reason to accept arbitrary numbers, and the cap bounds every downstream
    report.
14. **A payment method belongs to one merchant**; another merchant's method ID on
    `POST /payments` is a 404, not a 403, so IDs cannot be probed.

## Idempotency

15. **The in-progress row is committed in its own transaction, before the work.**
    That is what makes a concurrent duplicate see `in_progress` and get a 409 rather
    than racing. The finished response is then written in the same transaction as
    the payment change, as specified.
16. **A failed write deletes its idempotency key.** If the work raises, the
    transaction rolls back, nothing changed, and the client may retry the same key.
    The alternative (storing the error) makes a legitimate retry after a fix
    impossible without a new key.
17. **Keys expire after 24 hours and an expired row is deleted on sight**, so a key
    can be reused a day later without a background job.

## Audit

18. **`seq` is assigned by the application under `pg_advisory_xact_lock`, not by a
    sequence.** The hash covers `seq`, so it must exist before the single INSERT.
    Using a database sequence would force an UPDATE after the insert, which the
    append-only trigger forbids.
19. **`audit_logs.actor_id` has no foreign key.** Audit history must survive any
    future change to the users table; a dangling UUID is more honest than a deleted
    audit trail.
20. **`/audit-logs/verify` recomputes every hash in `seq` order** and reports the
    first broken entry with a reason (`sequence_gap`, `prev_hash_mismatch`,
    `hash_mismatch`). Timestamps are normalised to UTC before hashing so a naive
    timestamp read back from the database still verifies.

## Configuration and transport

21. **Secrets are validated at startup, including a repeated-character check and a
    placeholder-substring check.** `changemechangeme...` repeated to 40 characters
    is rejected, not accepted for its length.
22. **`COOKIE_SECURE=false` is refused when `APP_MODE=production`.**
23. **Health checks answer at both `/health` and `/api/v1/health`** so container
    probes and API clients both work.
24. **Uvicorn loads the app as a factory** (`app.main:create_app --factory`).
    Building it at import time would turn a configuration error into a `SystemExit`
    during any unrelated import (tests, Alembic).
25. **The access log records method, path, status, duration and request ID only.**
    No bodies, no headers, and a redaction filter scrubs passwords, tokens and card
    numbers from anything that does get logged.
26. **`X-Forwarded-For` is not trusted.** The client IP is the peer address, which is
    correct behind the single Compose network and avoids a spoofable rate-limit key.

## Environment

27. **SQLite is supported for the smoke harness only.** The application warns on
    startup when it sees a SQLite URL. This exists because the build machine has no
    PostgreSQL; it is not a supported deployment and it does not replace the
    specified PostgreSQL test suite.
28. **The in-memory rate limiter is selected by database dialect.** Production code
    paths use the atomic PostgreSQL upsert; the in-memory store exists so the smoke
    harness can exercise the same limiter contract.

## Webhooks

29. **The delivery row is written inside the payment's transaction, and the
    worker sends it afterwards.** That is the outbox pattern: no webhook can be
    announced for a payment that rolled back, and none can be lost after one that
    committed.
30. **The endpoint secret is shown once, at creation, and never again.** Listing
    endpoints returns no secret. A merchant that loses it registers a new endpoint.
    The secret is stored AES-256-GCM encrypted with the row ID as associated data.
31. **`DELETE /webhook-endpoints/{id}` deactivates rather than deletes.** Delivery
    history is evidence; deleting the endpoint would cascade it away. A disabled
    endpoint's pending deliveries are marked failed with `endpoint_removed`.
32. **URL policy: allowlist first, then address checks.** The hostname must be on
    `WEBHOOK_ALLOWED_HOSTS`; IP literals are refused even if listed (a literal
    cannot be re-resolved and therefore cannot be re-checked); the hostname is
    resolved before every send; loopback, link-local/metadata, multicast, reserved
    and unspecified addresses are always refused; redirects are never followed, so
    a 3xx counts as a failed delivery. This is stricter than the specification
    requires, which only says "allow only configured hosts".
33. **A blocked URL fails the delivery instead of retrying.** Retrying a policy
    refusal would hammer a host that will never be allowed.
34. **The retry ladder is exactly 1 min, 5 min, 30 min, 2 h, 12 h, then failed**,
    counted from the failed attempt. `POST /webhook-deliveries/{id}/retry` resets a
    delivery to pending with a zero attempt count so an operator can drive it again
    after fixing their receiver.
35. **Delivery bodies are canonical JSON** (`sort_keys`, no whitespace) so the
    signed bytes are reproducible from the stored payload. The receiver signs and
    verifies the raw body it received, not a re-serialised version.
36. **Delivery is at-least-once, not exactly-once.** A delivery is claimed, sent,
    then recorded. If the worker dies between send and record, the row stays
    `delivering` and is picked up again when due, so a receiver may see the same
    event twice. That is why the signature header carries a timestamp and why the
    specification requires the receiver to ignore repeated event IDs.
37. **The mock receiver keeps de-duplication state in memory**, bounded to the
    last 500 event IDs. It is a lab receiver, not a production endpoint; the
    specification only asks that repeated event IDs be ignored.

## Lab target and scanner

38. **The lab target is the same image with APP_MODE=lab, not a fork.** A fork
    would drift. The flaws are small guarded branches in the real code, and the
    startup guard refuses to run with any switch on outside lab mode.
39. **The flaw registry is the single source of truth.** The switches, the check
    metadata (title, OWASP category, severity, CVSS vector, remediation) and the
    startup error all read one list, so a finding can never describe a flaw that
    does not exist.
40. **Lab-only routes are mounted only when APP_MODE=lab**: the injectable search,
    the debug route and the unsigned receiver. The main app's surface stays exactly
    as specified.
41. **The scanner takes a target ID from a fixed server-side list** and refuses
    anything else with 422. There is no code path that accepts a URL.
42. **The scanner resets the lab through the lab's own route** (`POST /lab/reset`,
    shared token) rather than reaching into the lab database. It keeps the scanner
    HTTP-only, and the lab keeps its data.
43. **The lab reset does not delete audit rows.** The audit log is append-only
    everywhere, including in the lab; a reset that could wipe it would undermine
    the point of the log.
44. **A crashing check is recorded as an error and the scan continues.** Errors are
    in the scan summary, never counted as passes, and a check error never closes or
    verifies a finding.
45. **Fingerprint = SHA-256(check_id + method + path_template + parameter)**, so a
    finding keeps its identity across scans and its history accumulates.
46. **Lifecycle: a re-detected fixed finding reopens; a fixed finding is verified
    only by a later scan in which that check completed.** A person may not set
    "verified" by hand (422), and accepted_risk / false_positive need a written
    reason.
47. **One scan per target at a time**, enforced by a check on queued/running scans
    plus a single worker claim, and a request cap of 10 requests per second through
    a shared governor. The rate-limit check sends at most 20 requests.
48. **Severity is stored per finding with a CVSS 3.1 vector**; ZAP's High/Medium/
    Low/Informational map onto the same five levels.

## ZAP and reports

49. **The plan is a file in the repository** (`zap/automation-plan.yaml`) and the
    scanner substitutes the lab token into a rendered copy in memory. The token is
    never written to the mounted directory.
50. **ZAP runs only when ZAP_API_KEY is set.** Without it the scan records
    `zap: not_configured` in its summary instead of pretending a ZAP pass happened.
51. **A ZAP failure is a scan error, not a clean result.** It is listed in
    `summary.errors` next to the custom checks' errors, and the custom findings are
    still stored.
52. **ZAP's web Top 10 tags are mapped onto the API Top 10 with a documented
    keyword table** (name, description, CWE, tags). The mapping is a heuristic, and
    it says so in the code: a ZAP alert always keeps its plugin id in `check_id`
    (`zap.<pluginId>`) so the original alert can be found.
53. **ZAP alerts are normalised into the same `CheckOutcome` shape as the custom
    checks**, so one fingerprint function, one severity scale and one report path
    cover both engines. Custom findings win a fingerprint collision.
54. **The HTML report is generated server-side and escapes every dynamic value.**
    The dashboard rule about never rendering scan output as HTML applies to the
    report too.
55. **The report lists the findings seen by that scan** (`last_scan_id`), not every
    finding ever recorded, so a report matches the run it describes.

## Dashboard

56. **The access token lives in memory only**, in a ref inside the auth context.
    Nothing is written to localStorage or sessionStorage, so a script injected
    into the page cannot read it back later. The refresh token stays an HttpOnly
    cookie the browser sends for us.
57. **Every request goes through one wrapper** (`src/api/client.ts`) that adds the
    bearer token, retries once after a refresh on a 401, and turns the API error
    envelope into an `ApiError` with the code and request id.
58. **Navigation and actions are hidden by permission, and the server still
    enforces everything.** Hiding a button is convenience; the API is the boundary.
59. **A denied route renders an explanation, not a blank page.** Each screen also
    has loading, empty and error states through one `StatePanel`.
60. **Scan output is only ever rendered as text.** No `dangerouslySetInnerHTML`
    anywhere in the app; evidence blocks are `<pre>` with React-escaped strings.
61. **The scan list polls every 3 seconds only while a scan is queued or running**,
    then stops. No permanent polling.
62. **Severity is always text plus colour**, never colour alone.
63. **The frontend is served by nginx with a single-origin proxy to the API**, so
    the browser never needs CORS in the container setup, and the app shell gets
    its own security headers.
64. **Charts are split into their own bundle** (Recharts is 385 kB), so the shell
    loads without them.

## Known limits

- No real card network, no real money, no PCI scope.
- No Playwright browser has run against the dashboard on this machine.
- No real ZAP has executed against the lab target on this machine.
- Compose, migrations against a live database, container-to-container webhook
  delivery and every concurrency test are written but unexecuted on this machine.
