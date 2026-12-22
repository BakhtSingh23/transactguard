# Progress

Updated: 2026-12-22. Phases 1-3 are built and tested. Phase 4 is next.

## Where the work stands

| Phase | State | Gate |
| --- | --- | --- |
| 1. Foundation | Built | Gate **not yet run here** (no Docker daemon, no PostgreSQL on this machine). Migrations verified by generating PostgreSQL DDL offline. |
| 2. Identity | Built | Gate **passed** in the SQLite API harness: 21 identity/permission/session tests, plus 272 unit tests. |
| 3. Payments | Built | Gate **partly passed**: state, refund, idempotency and encryption tests pass here; the two concurrency gates need PostgreSQL and are written but skipped. |
| 4. Protection | Not started | Webhooks, mock merchant, rate-limit routes, hardening |
| 5. Scanner | Not started | Lab target, flaw switches, custom checks, worker |
| 6. ZAP and reports | Not started | Automation plan, merge, evidence, export |
| 7. Dashboard | Not started | React screens |
| 8. Finish | Not started | README, demo data, coverage, dependency audit |

## What runs, verified

```
$ python -m pytest -q tests/unit tests/smoke --cov=app
325 passed in 14.20s
TOTAL  2149 stmts  293 miss  392 branch  89 partial  82%
```

Line coverage 86% (2149 - 293 / 2149), branch coverage 82%. `.coveragerc` sets
`concurrency = greenlet,thread`; without it, coverage silently stops tracing at
the first `await session.execute(...)` and under-reports by about ten points.

- 272 unit tests: config and secret validation, AES-256-GCM, JWT (tamper, expiry,
  `alg: none`, issuer, audience, missing claims), the full role/permission matrix,
  every payment transition, idempotency hashing, the audit hash chain, token-bucket
  maths, log redaction, the test-card table.
- 53 API tests against the real application over SQLite: registration, cookie
  attributes, lockout after 5 failures, refresh rotation and reuse detection,
  logout, cross-merchant 404s, staff-cannot-refund, admin-cannot-tokenise,
  last-owner protection, permission denials audited, audit verify, tokenisation,
  encrypted holder name, no PAN anywhere in the database, authorise/capture/void/
  refund, over-refund, replay, key mismatch, in-flight key, expired key, listing
  with cursor and filters, security headers, request-id echo, 64 KB body limit.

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

## Next

Phase 4: Protection. Signed webhooks with the outbox pattern, the merchant_mock
receiver, SSRF allowlist, per-route rate limits and HTTP hardening, then the
signature/replay gate.
