# TransactGuard

A simulated payment gateway, plus a scanner that attacks it and reports what it finds. No real money, no real card networks, no real card data.

Built to the TransactGuard build specification (Dec 22, 2026).

**Status: phases 1-7 are built** (foundation, identity, payments, protection, scanner, ZAP and reports, dashboard). Phase 8 (finish) is next. See `PROGRESS.md` for exactly what runs and what does not yet.

---

## What exists today

| Area | State |
| --- | --- |
| Compose stack (db, api, worker, merchant_mock) | Written. **Not run** in this build environment (no Docker daemon). |
| Alembic migrations, incl. append-only audit trigger | Written, compiles to PostgreSQL DDL. **Not applied** to a live database here. |
| Config with fail-fast secret checks | Done and unit-tested. |
| Health and readiness routes | Done and tested. |
| Registration, login, refresh rotation, reuse detection, lockout | Done and tested end to end. |
| Five roles, one permission map, deny-by-default dependency | Done and tested. |
| Hash-chained audit log with verify | Done and tested, including forced-edit detection. |
| Card tokenisation, AES-256-GCM field encryption | Done and tested. |
| Payment states, capture, void, refund | Done and tested, every transition. |
| Idempotent writes | Done and tested (replay, mismatch, in-flight). |
| Signed webhooks with the outbox pattern, retry ladder, SSRF guard | Done and tested (17 API/worker tests, 37 unit tests). |
| merchant_mock receiver (signature, 300 s window, event de-duplication) | Written. **Not run** as a container here. |
| Rate limiting (login, register, payment writes, general) | Done. The PostgreSQL store is written; only the in-memory store has been executed here. |
| Lab target with 12 switchable flaws, refused outside APP_MODE=lab | Done and tested (13 tests: one per switch plus a clean-lab sweep). |
| 12 custom scanner checks, runner, worker, findings API | Done and tested end to end: 12 of 12 detected, 0 on a clean lab. |
| ZAP Automation Framework plan and client | Written and tested against stubs. **No real ZAP has run** (no Docker here). |
| JSON and HTML report export | Done and tested, including escaping of untrusted scan output. |
| React dashboard: 10 screens with loading, empty, error and denied states | Built. TypeScript clean, production build works, 14 unit tests pass. **No Playwright run** (no browsers here). |
| Dashboard | Not built yet (phase 7). |

---

## Quick start (on a machine with Docker)

```bash
git clone <repo> && cd transactguard
cp .env.example .env
```

Fill in four values in `.env`:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"          # JWT_SECRET
python -c "import base64,os; print(base64.b64encode(os.urandom(32)).decode())"  # ENCRYPTION_KEY
python -c "import secrets; print(secrets.token_urlsafe(32))"          # MOCK_WEBHOOK_SECRET
# POSTGRES_PASSWORD: any strong password, also pasted into DATABASE_URL
# SEED_PASSWORD: 12+ characters for the demo accounts
```

```bash
make setup     # builds images
make up        # starts db, api, worker and waits for health
make seed      # demo merchants, users and payments
```

- Dashboard: http://127.0.0.1:5173
- API: http://127.0.0.1:8000/health
- OpenAPI docs: http://127.0.0.1:8000/docs

The app refuses to start with a clear message if a secret is missing, too short, or a placeholder.

### 5-minute demo

```bash
# 1. Create a merchant (owner role is forced server-side)
curl -s -X POST localhost:8000/api/v1/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"merchant_name":"Demo Co","email":"demo@demo.test","password":"correct-horse-battery"}' | jq

TOKEN=<access_token from above>

# 2. Tokenise a test card (only the three documented numbers work)
curl -s -X POST localhost:8000/api/v1/payment-methods \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"card_number":"4242 4242 4242 4242","exp_month":12,"exp_year":2030,"holder":"Demo Customer"}' | jq

# 3. Authorise a payment (Idempotency-Key is required)
curl -s -X POST localhost:8000/api/v1/payments \
  -H "Authorization: Bearer $TOKEN" -H 'Idempotency-Key: demo-1' -H 'Content-Type: application/json' \
  -d '{"amount":249900,"currency":"INR","payment_method_id":"<pm id>"}' | jq

# 4. Capture, then refund part of it
curl -s -X POST localhost:8000/api/v1/payments/<payment id>/capture \
  -H "Authorization: Bearer $TOKEN" -H 'Idempotency-Key: demo-2' | jq
curl -s -X POST localhost:8000/api/v1/payments/<payment id>/refunds \
  -H "Authorization: Bearer $TOKEN" -H 'Idempotency-Key: demo-3' -H 'Content-Type: application/json' \
  -d '{"amount":50000,"reason":"partial return"}' | jq
```

# 5. Webhooks: the seed registered the merchant_mock receiver, so capture already
#    produced a delivery. Watch the retry ladder by setting MOCK_FAIL_FIRST_N=2.
curl -s localhost:8000/api/v1/webhook-deliveries -H "Authorization: Bearer $TOKEN" | jq

Try the same `Idempotency-Key` twice: the second call replays the first response and no second payment exists. Change the body under the same key: 422. Refund more than was captured: 422. Capture a voided payment: 409.

---

## Architecture

```
browser ──► frontend (phase 7) ──► api ──► PostgreSQL
                                    │
                                    └──► worker (webhook delivery, scans)
```

- **api** — FastAPI, Pydantic v2, SQLAlchemy 2 async. Route handlers stay thin; business rules live in `app/services/`.
- **worker** — separate process for background jobs. Phase 1 ships the process and its shutdown path; webhook delivery (phase 4) and scans (phase 5) add handlers.
- **db** — PostgreSQL 16. Not published to the host; reachable only inside the Compose network.

Repository layout follows the specification:

```
backend/app/{api,core,models,schemas,services,scanner}
backend/alembic/versions
backend/tests/{unit,integration,security,scanner,smoke}
docker-compose.yml  .env.example  Makefile
```

### Data model notes

- Money is an integer in minor units plus an ISO 4217 currency. Never a float.
- `payments` carries the invariant `refunded_amount <= captured_amount <= amount` as a database CHECK constraint, not only in code.
- `payment_events` is append-only. `audit_logs` is append-only and enforced by a PostgreSQL trigger (migration 0002).
- Every query on merchant data filters by the caller's merchant ID. Another merchant's object is a 404.

---

## Security decisions

- **Passwords**: argon2id (3 passes, 64 MiB, parallelism 4). Minimum 12 characters.
- **Access tokens**: HS256 JWT, 15 minutes, `sub`/`role`/`merchant_id`/`iat`/`exp`/`jti`/`iss`/`aud`. Algorithm pinned on verify; `alg: none`, wrong issuer, wrong audience and expired tokens are rejected (unit-tested).
- **Refresh tokens**: random 48 bytes, 7 days, `HttpOnly; Secure; SameSite=Strict`, path-scoped to `/api/v1/auth`, rotated on every use. Reusing a rotated token revokes the whole family and is audited.
- **Lockout**: 5 failed logins locks the account for 15 minutes. The error stays identical to a wrong password so account existence is never revealed.
- **Authorisation**: one permission map in `app/core/permissions.py`, enforced by a FastAPI dependency that denies by default and audits every denial. Role is read from the database on each request, so a demoted user loses access immediately.
- **Encryption**: AES-256-GCM, fresh 12-byte nonce, the row ID as associated data, `key_version` stored beside each value so keys can rotate.
- **Audit chain**: `hash = SHA-256(prev_hash + canonical_json(entry))`. `seq` is assigned under a PostgreSQL advisory lock so the hash exists before the single INSERT (the trigger forbids later UPDATEs). `/api/v1/audit-logs/verify` reports the first broken entry.
- **Idempotency**: the `(merchant_id, key)` unique constraint picks the winner. Same key + same body replays the stored response; different body is 422; still in progress is 409; keys expire after 24 hours.
- **Webhooks**: a delivery row is written in the same transaction as the payment change (outbox), then sent by the worker with `X-TG-Signature: t=<unix>,v1=<hex HMAC-SHA256(secret, t + "." + raw_body)>`. Retries at 1 min, 5 min, 30 min, 2 h and 12 h, then failed. The receiver compares in constant time, rejects timestamps older than 300 seconds and ignores repeated event IDs.
- **Webhook URLs**: only hosts on `WEBHOOK_ALLOWED_HOSTS` are accepted, IP literals are refused outright, the hostname is re-resolved before every send, loopback and link-local (metadata) addresses are blocked, and redirects are never followed.
- **Reports**: `GET /api/v1/scans/{id}/report?format=json|html`. The HTML report is built server-side with every scan-derived value escaped; scan output is untrusted input.
- **Transport**: 64 KB body limit, strict CORS allowlist, security headers, no stack traces, request IDs on every response, passwords/tokens/card numbers redacted in logs.

## Test cards

| Number | Result |
| --- | --- |
| 4242 4242 4242 4242 | Approved |
| 4000 0000 0000 0002 | Declined |
| 4000 0000 0000 9995 | Insufficient funds |

Every other number is rejected with 422. No full card number or CVV is ever stored, logged or returned.

---

## Testing

```bash
make test        # the specified suite: PostgreSQL, run inside Compose
make test-smoke  # no database server needed: unit tests + API smoke suite
make test-ui     # frontend unit tests (vitest)
make e2e         # the one Playwright demo run (needs make up && make seed)
```

- `backend/tests/unit` — pure logic: config, crypto, JWT, permissions, state machine, idempotency hashing, audit chain, rate-limit maths, redaction, test cards.
- `backend/tests/smoke` — the real app over SQLite: registration, lockout, refresh reuse, permissions, cross-merchant 404s, the full payment lifecycle, idempotency, encryption at rest, audit verification.
- `backend/tests/smoke/test_webhook_delivery.py` — endpoint CRUD, secret shown once, outbox rows written with the payment, real HMAC verification against a stub receiver, the retry ladder, SSRF refusal at send time, retry endpoint.
- `frontend/src/**/*.test.tsx` — vitest: money and severity formatting, status words, every state panel, query-string building.
- `frontend/e2e/demo.spec.ts` — the Playwright run: sign in, pay, capture, scan, open a finding, change its status.
- `backend/tests/integration` — needs PostgreSQL: 20 parallel requests with one key, parallel refunds, the audit trigger, the money CHECK constraint, rate limiting. **Skipped when no database is reachable**, and reported as skipped, never as passed.

## Known limits

- No real card network, no real money, no PCI scope. Amounts are simulated.
- `APP_MODE=lab` and the flaw switches arrive with the scanner (phase 5).
- No Playwright browser has run against the dashboard on this machine.
- SQLite is supported only for the local smoke harness; PostgreSQL is the only supported deployment.
