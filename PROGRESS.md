# Progress

Updated: 2026-12-22. Phases 1-7 are built. Phase 8 (finish) is next.

## Where the work stands

| Phase | State | Gate |
| --- | --- | --- |
| 1. Foundation | Built | Gate **not yet run here** (no Docker daemon, no PostgreSQL on this machine). Migrations verified by generating PostgreSQL DDL offline. |
| 2. Identity | Built | Gate **passed** in the SQLite API harness: 21 identity/permission/session tests, plus 272 unit tests. |
| 3. Payments | Built | Gate **partly passed**: state, refund, idempotency and encryption tests pass here; the two concurrency gates need PostgreSQL and are written but skipped. |
| 4. Protection | Built | Gate **partly passed**: 54 signature/outbox/retry/SSRF tests pass in the harness; end-to-end delivery between containers is unverified. |
| 5. Scanner | Built | Gate **passed in-process**: every switch is detected (12 of 12), a clean lab reports zero, a crashing check is an error not a pass, a fixed finding is verified by a later clean scan. Container-to-container scanning is unverified. |
| 6. ZAP and reports | Built | Gate **partly passed**: merge, client and both report formats tested; a real ZAP run needs Docker and is unverified. |
| 7. Dashboard | Built | Gate **partly passed**: TypeScript clean, production build works, 14 vitest tests pass. The Playwright run is written and unexecuted. |
| 8. Finish | Not started | README, demo data, coverage, dependency audit |

## What runs, verified

```
$ python -m pytest -q tests/unit tests/smoke
470 passed in 61.40s
```

- 358 backend unit tests and 112 backend API/scanner tests.
- Frontend: 14 vitest tests, `tsc --noEmit` clean, `vite build` produces a split
  bundle (react 164 kB, charts 385 kB, app 63 kB before gzip).
- Phase 5 additions: 13 lab-flaw tests (one per switch plus a clean-lab sweep), 4 scanner end-to-end tests, 10 scan/finding route tests. `.coveragerc` sets
`concurrency = greenlet,thread`; without it, coverage silently stops tracing at
the first `await session.execute(...)` and under-reports by about ten points.

- 309 unit tests: config and secret validation, AES-256-GCM, JWT (tamper, expiry,
  `alg: none`, issuer, audience, missing claims), the full role/permission matrix,
  every payment transition, idempotency hashing, the audit hash chain, token-bucket
  maths, log redaction, the test-card table, webhook signatures and the retry
  ladder, and the webhook URL policy (allowlist, IP literals, metadata range,
  loopback, mixed DNS answers, credentials in the URL).
- 70 API tests against the real application over SQLite: registration, cookie
  attributes, lockout after 5 failures, refresh rotation and reuse detection,
  logout, cross-merchant 404s, staff-cannot-refund, admin-cannot-tokenise,
  last-owner protection, permission denials audited, audit verify, tokenisation,
  encrypted holder name, no PAN anywhere in the database, authorise/capture/void/
  refund, over-refund, replay, key mismatch, in-flight key, expired key, listing
  with cursor and filters, security headers, request-id echo, 64 KB body limit,
  webhook endpoint CRUD with the secret shown once, outbox rows written in the
  payment's transaction, a real HMAC-verified delivery through a stub receiver,
  the 1 min / 5 min retry ladder, abandonment after five retries, SSRF refusal
  when a stored URL is rewritten, and retry permission/tenancy rules.

## What is unverified, and why

This machine has no Docker daemon and no PostgreSQL server. Python here is 3.10;
the container image is python:3.12-slim. Anything below was written but not
executed, and must not be described as working until it runs on a machine with
Docker:

| Unverified | Run this |
| --- | --- |
| Compose stack comes up healthy | `cp .env.example .env` (fill secrets), `make setup`, `make up` |
| Migrations apply to PostgreSQL | `make migrate` (runs `alembic upgrade head` in the api container) |
| Audit UPDATE/DELETE trigger blocks edits | `make test` (runs `tests/integration/test_database_rules.py`) |
| 20 parallel requests, one key, one payment | `make test` (`tests/integration/test_concurrency.py`) |
| Parallel refunds never exceed captured | same file |
| Rate limiting returns 429 on PostgreSQL | same file |
| The scanner over the network against lab_api as a container | `make up`, set the FLAW_* switches in .env, restart lab_api, `make scan` |
| A real ZAP run (the plan executed by ghcr.io/zaproxy/zaproxy:stable) | `make up` with ZAP_API_KEY set, then start a scan and read `scans.summary.zap` |
| The Playwright demo run | `make up && make seed`, then `E2E_PASSWORD=<seed password> make e2e` (needs Playwright browsers) |
| Container-to-container webhook delivery (worker -> merchant_mock) | `make seed`, then capture a payment and `docker compose logs worker merchant_mock` |
| merchant_mock as a container | The receiver's logic itself is verified in-process: 8 tests in `tests/smoke/test_merchant_mock_receiver.py`, plus a manual run of the real app on a local port (valid, replay, tampered body, wrong secret, old timestamp, missing header, configured failures) |
| MOCK_FAIL_FIRST_N retry demonstration | set `MOCK_FAIL_FIRST_N=2`, restart merchant_mock, capture a payment, watch `webhook-deliveries` |
| 85% coverage target under PostgreSQL | `make test` then `pytest --cov=app` inside the container |

The integration suite is written and skips with an explicit reason when no
database is reachable. It is never reported as passing.

Migration check that *was* possible here:

```
$ DATABASE_URL=postgresql+asyncpg://u:p@localhost:5432/db \
    alembic upgrade head --sql
-- emits valid PostgreSQL DDL for all ten tables, all constraints, and both triggers
```

## Assumptions made

1. Python 3.10 on this build machine; the code avoids 3.11+ only syntax so the
   tests run here, while the image stays on 3.12 as specified.
2. SQLite support exists only for the local smoke harness. The app logs a warning
   when it sees a SQLite URL, and PostgreSQL is the only supported deployment.
3. The rate limiter has two stores: PostgreSQL (production) and in-memory (smoke
   harness and unit tests). The choice is made from the database dialect.
4. Compose grows with the phases. Phase 1 has `db`, `api`, `worker`. `merchant_mock`
   arrives in phase 4, `lab_db`/`lab_api`/`zap` in phases 5-6, `frontend` in phase 7.
5. Test-card outcomes are derived from brand + last4 on the tokenised record, so a
   PAN is never reconstructed to decide an authorisation.
6. `make seed` is idempotent: it skips a merchant that already has an owner.
7. The seed registers `http://merchant_mock:9000/webhooks/<merchant>` using
   MOCK_WEBHOOK_SECRET so the demo has a working receiver out of the box.
8. The worker polls every 5 seconds and claims up to 10 due deliveries with
   `FOR UPDATE SKIP LOCKED`, so two workers never send the same delivery.

## Next

Phase 8: Finish. README polish, demo data, coverage numbers, pip-audit and
npm audit, and the final demo script.
