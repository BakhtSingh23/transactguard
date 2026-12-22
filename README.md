# TransactGuard

A simulated card-payment gateway and a security scanner that attacks it, with a dashboard that turns every finding into evidence you can hand to an engineer.

No real money, no card networks, no real card data. The gateway is deliberately built twice: a hardened version, and a lab copy with twelve classic API flaws that you can switch on and off per flaw. The scanner finds them, proves each one with the captured request and response, and tracks it across scans.

Built to the TransactGuard build specification (Dec 22, 2026).

**Live recorded demo:** https://bakhtsingh23.github.io/transactguard/ — the real dashboard answering from responses captured during an actual scan of the flawed lab. It is a static showcase, so a banner says so on every screen and writes are refused. The application itself is unchanged: the demo build is a separate Vite target (`VITE_DEMO_MODE=1`), never the default.

---

## What is here, in one screen

| Piece | What it does |
| --- | --- |
| **Gateway** (`api`, `worker`) | FastAPI service: registration, sessions, RBAC, card tokenisation, payments (authorise, capture, void, refund), idempotent writes, signed webhooks, hash-chained audit log. |
| **Lab target** (`lab_api`) | The same code with twelve `FLAW_*` switches. Refuses to start with any switch on unless `APP_MODE=lab`. Reachable only inside the Compose network. |
| **Scanner** | Twelve hand-written checks plus an OWASP ZAP Automation Framework pass. Rate-governed, evidence-capturing, de-duplicated by fingerprint, with a finding lifecycle (open, fixed, verified). |
| **Dashboard** (`frontend`) | React + TypeScript: payments, webhooks, scans, findings, evidence, scan comparison, audit log with chain verification. Role-aware, deny-by-default. |

## Why it exists

Most "API security" demos are a list of curl commands. This one is a whole system: a payment gateway that behaves like a real one (idempotency, outbox, retries, audit chain), an attacker that lives inside the same repository, and a dashboard that shows what was found, what was fixed, and what was verified by a later scan. The point is the loop: **exploit, prove, fix, verify**.

---

## Architecture

```mermaid
flowchart LR
  subgraph host["Host (127.0.0.1 only)"]
    B[Browser]
  end

  subgraph appnet["app_net (bridge)"]
    FE["frontend<br/>nginx + built React<br/>:5173"]
    API["api<br/>FastAPI<br/>:8000"]
    WK["worker<br/>outbox + scan jobs"]
    MM["merchant_mock<br/>webhook receiver"]
  end

  DB[("db<br/>PostgreSQL 16")]
  LDB[("lab_db<br/>PostgreSQL 16")]

  subgraph labnet["lab_internal (internal: true, no route out)"]
    LAB["lab_api<br/>same code, FLAW_* on"]
  end

  subgraph za["zap_net"]
    ZAP["zap<br/>OWASP ZAP baseline"]
  end

  B --> FE
  B --> API
  FE --> API
  API --> DB
  WK --> DB
  API -->|"webhook deliveries"| MM
  API -->|"scan orchestration"| LAB
  LAB --> LDB
  API --> ZAP
  ZAP -->|"attacks"| LAB
```

Two properties of that picture are load-bearing:

- Only `frontend` and `api` publish ports, and both bind `127.0.0.1`. The lab and the database are unreachable from the host network.
- `lab_internal` is `internal: true`. The vulnerable copy has no route to the internet, so a flaw you switch on cannot be used to reach anything outside the box.

## Quick start (Docker)

```bash
git clone https://github.com/BakhtSingh23/transactguard.git
cd transactguard
cp .env.example .env

# Fill the REQUIRED values in .env. Generate them:
python -c "import base64,os; print(base64.b64encode(os.urandom(32)).decode())"   # ENCRYPTION_KEY
python -c "import secrets; print(secrets.token_urlsafe(48))"                      # JWT_SECRET
python -c "import secrets; print(secrets.token_urlsafe(32))"                      # SEED_PASSWORD, MOCK_WEBHOOK_SECRET, LAB_RESET_TOKEN

docker compose up -d --build      # db, api, worker, frontend, merchant_mock, lab_db, lab_api, zap
docker compose exec api python -m app.seed
open http://127.0.0.1:5173        # dashboard
open http://127.0.0.1:8000/docs   # API
```

Seeded accounts (password = `SEED_PASSWORD` from `.env`):

| Email | Role | Sees |
| --- | --- | --- |
| `admin@transactguard.test` | platform_admin | everything |
| `analyst@transactguard.test` | security_analyst | scans, findings, payments, audit log |
| `auditor@transactguard.test` | auditor | audit log, findings (read-only) |
| `northwind@demo.test` | merchant_owner | Northwind's payments, webhooks, users |
| `staff@northwind.test` | merchant_staff | Northwind's payments (no refunds) |
| `lumen@demo.test` | merchant_owner | a second merchant, for cross-tenant checks |

## Demo script (five minutes)

1. Sign in as `analyst@transactguard.test`. **Overview** shows volume, findings by severity and the last scan.
2. **Scans → Start scan.** The lab runs with all twelve flaws on. The scan completes in seconds with twelve findings: four critical, five high, two medium, one low.
3. **Findings → open any finding.** You get the OWASP category, CVSS vector, why it matters, how to fix it, the reproduction steps, the exact request and response captured at the moment of the exploit, and a copy-able `curl`.
4. Turn one flaw off and scan again:

   ```bash
   # in .env: FLAW_BOLA=false
   docker compose up -d lab_api
   ```

   Run a second scan. **Scan comparison** shows what is new, what is fixed, and what is still open between the two scans, and the fixed finding is marked *verified* by the clean pass rather than simply disappearing.
5. **Audit log** as `auditor@transactguard.test` → **Verify now**. Every entry is hash-chained to the one before it; edit a row in the database directly and verification reports the exact sequence where the chain breaks.

## Screenshots

Captured from the real stack (FastAPI on SQLite, lab API with all twelve flaws on, Vite, headless Chromium at 1440x900) by `frontend/shots.mjs`. No mock data: every number on these screens came out of the API.

| | |
| --- | --- |
| ![Login](docs/screenshots/01-login.png) | ![Overview](docs/screenshots/02-overview.png) |
| ![Payments](docs/screenshots/03-payments.png) | ![Payment detail](docs/screenshots/04-payment-detail.png) |
| ![Findings](docs/screenshots/07-findings.png) | ![Finding detail](docs/screenshots/08-finding-detail.png) |
| ![Scan comparison](docs/screenshots/09-compare.png) | ![Audit log](docs/screenshots/10-audit-log.png) |

Also captured: [scans](docs/screenshots/06-scans.png), [webhooks](docs/screenshots/11-webhooks.png), [permission denied](docs/screenshots/05-permission-denied.png).

---

## Security model, and the reasoning behind it

**Sessions.** Argon2id password hashes. Access token is a 15-minute JWT with `iss`, `aud`, `jti` and a pinned algorithm; the refresh token is a random 32-byte secret in an HttpOnly, `SameSite=Strict` cookie scoped to `/api/v1/auth`, stored hashed, rotated on every use, and reuse of a rotated token kills the whole family. Five failed logins lock the account for 15 minutes, and the lock returns the same `invalid_credentials` error as a wrong password: the real reason goes to the audit log, never to the client.

**Authorisation.** One permission map, deny-by-default dependency, five roles. The role used for authorisation is read from the database on every request, not from the token, so a demotion takes effect immediately instead of when the token expires. Cross-tenant access answers `404`, not `403`, so object existence does not leak.

**Idempotency.** Every mutating payment call takes an `Idempotency-Key`. The key is stored with a hash of the request body under a unique constraint, so the same key with a different body is a `409` (not a silent replay), a replay of the same request returns the stored response, and a concurrent duplicate waits for the first to finish. This is why the lab's `FLAW_NO_IDEMPOTENCY` check can prove a double refund: it replays one key and observes two refunds.

**Webhooks.** Writes never block on HTTP. A payment event writes a delivery row in the same transaction as the state change (the outbox pattern), and the worker delivers it separately. Payloads are signed HMAC-SHA256 over `timestamp.body` with a 300-second window; the receiver de-duplicates by event id. Retries follow a fixed ladder (1 min, 5 min, 30 min, 2 h, 12 h) and stop after the last one, with every attempt recorded. The URL is validated against an allowlist and refused if it resolves to loopback, a private range, a link-local or cloud-metadata address, or if the hostname resolves differently on a second lookup (SSRF guard, including the redirect case).

**Audit chain.** `hash = SHA-256(prev_hash + canonical_json(entry))`, starting from a 64-zero genesis. Entries are append-only, enforced by a database trigger as well as by the application, and `GET /api/v1/audit-logs/verify` recomputes the chain and reports the first sequence that does not match. Tampering is detectable even by someone with database access, which is the point of a chain rather than a table.

**Encryption at rest.** Card data is never stored. The PAN is tokenised; the token maps to a masked display value and, where a value must be recoverable, AES-256-GCM with a versioned key (`ENCRYPTION_KEY`, optional `ENCRYPTION_KEYS` map for rotation). Test cards decide the outcome: `4242 4242 4242 4242` approves, `4000 0000 0000 0002` declines, `4000 0000 0000 9995` reports insufficient funds.

**Rate limits.** Token-bucket per key: 5 logins/minute, 3 registrations/minute, 60 payment writes/minute, 120 requests/minute generally. The store is pluggable; the PostgreSQL implementation is the one Compose uses.

**Failure modes.** Config refuses to boot on a placeholder or short secret. The lab refuses to boot with a flaw switch on outside `APP_MODE=lab`. Logs are redacted at the formatter, so a token, cookie, PAN or webhook secret cannot reach stdout even from an exception.

## The scanner

Twelve checks, one per flaw, plus ZAP. Each check is a small class: it gets a rate-governed HTTP client, the tokens it needs, and a recorder; it returns zero or more findings, each with the request and response that proves it.

| OWASP API Top 10 (2023) | Switch | Check | Severity |
| --- | --- | --- | --- |
| API1 Broken object level authorisation | `FLAW_BOLA` | `bola.cross_merchant_payment` | critical |
| API2 Broken authentication | `FLAW_JWT` | `auth.token_validation` | critical |
| API3 Broken object property level authorisation | `FLAW_MASS_ASSIGN` | `auth.mass_assignment` | high |
| API3 Broken object property level authorisation | `FLAW_DATA_EXPOSURE` | `data.excessive_exposure` | high |
| API4 Unrestricted resource consumption | `FLAW_NO_RATE_LIMIT` | `auth.missing_rate_limit` | medium |
| API5 Broken function level authorisation | `FLAW_BFLA` | `auth.function_level_access` | critical |
| API6 Unrestricted access to sensitive business flows | `FLAW_NO_IDEMPOTENCY` | `payments.refund_replay` | high |
| API7 Server-side request forgery | `FLAW_SSRF` | `webhooks.ssrf` | high |
| API8 Security misconfiguration | `FLAW_SQLI` | `search.sql_injection` | critical |
| API8 Security misconfiguration | `FLAW_MISCONFIG` | `config.misconfiguration` | medium |
| API9 Improper inventory management | `FLAW_DEBUG_ROUTE` | `config.debug_route` | low |
| API10 Unsafe consumption of APIs | `FLAW_WEBHOOK_UNSIGNED` | `webhooks.unsigned_event` | high |

Design rules that matter:

- **A check that cannot run is an error, never a pass.** If the target does not answer its health check the scan is marked `failed` and every check is recorded as an error. If a login the check needs is rejected, that check errors instead of returning an empty (passing) list. A scan can therefore never look clean because the target was down.
- **Findings are de-duplicated by fingerprint** (check, method, endpoint, parameter), so ten scans produce twelve findings, not a hundred and twenty rows.
- **Lifecycle.** A finding that is absent from a later scan of the same target is marked *fixed*; a later clean scan *verifies* it. That is what makes "compare" meaningful rather than decorative.
- **The scanner is rate-governed** at 10 requests/second with a hard burst cap, so a scan cannot be mistaken for a denial-of-service test.
- **ZAP is optional and honest.** If `ZAP_API_KEY` is not set the scan records `zap: not_configured` rather than pretending a ZAP pass ran.

## Tests and evidence

Everything below was executed in the build environment (Linux, Python 3.10, Node 22, SQLite harness, no Docker daemon, no PostgreSQL server). Commands are exactly as run.

| Evidence | Result |
| --- | --- |
| `pytest -q tests/unit tests/smoke` | **472 passed** (63.99 s; 75.48 s with coverage on) |
| Coverage (`--cov=app`, `.coveragerc` with `concurrency = greenlet,thread`) | **85% statements** (3990 statements, 460 missed), **79% branches** (782 branches, 160 missed) |
| `npx tsc --noEmit` | clean |
| `npx vitest run` | **14 passed** |
| `npm run build` | app 63.92 kB (15.41 kB gzip), react 180.70 kB (59.34), charts 385.50 kB (106.12), query 39.47 kB, css 10.97 kB |
| `alembic upgrade head --sql` against a PostgreSQL URL | 4 revisions, 17 `CREATE TABLE` statements, no errors |
| Scanner against the lab with all flaws on | **12 findings** (4 critical, 5 high, 2 medium, 1 low), 43 requests, 6.0 s |
| Scanner against the same lab with every flaw off | **0 findings**, 56 requests |
| Screenshot pass (`frontend/shots.mjs`, Playwright Chromium) | 11 screens at 1440x900, from the real stack |

`.coveragerc` sets `concurrency = greenlet,thread`. Without it, coverage stops tracing at the first `await session.execute(...)` and under-reports by about ten points; that is a trap worth knowing if you measure this yourself.

### What was verified where

| Area | How it was verified | Confidence |
| --- | --- | --- |
| Config, crypto, JWT, permissions, state machine, idempotency, audit chain, SSRF policy, retry ladder | Unit tests | high |
| API behaviour end to end (auth, payments, refunds, webhooks, scans, findings, audit) | Smoke suite against the real app on SQLite | high |
| Twelve flaws detected, clean lab reports zero, crashing check is an error | Scanner end-to-end tests, plus the real scans above | high |
| Dashboard screens, permissions, empty and denied states | TypeScript, vitest, and the Playwright screenshot pass | high |
| PostgreSQL migrations, triggers, and the two concurrency gates | Generated offline as PostgreSQL DDL; **not applied to a live server** | medium |
| `docker compose up` (eight services, networks, healthchecks) | Written to the specification; **no Docker daemon in the build environment** | unverified |
| ZAP Automation Framework run | Client and plan tested against stubs; **no ZAP container here** | unverified |
| Container-to-container webhook delivery and worker retries | Logic tested; the actual cross-container path **not exercised** | unverified |

## Known limits and non-goals

- **Not a real payment gateway.** No card networks, no PCI scope, no settlement. Test PANs only; nothing resembling real card data is stored.
- **The lab is deliberately vulnerable and must never be deployed outside a local Compose network.** It refuses to start with a flaw on outside `APP_MODE=lab`, and `lab_internal` has no route out, but that is defence in depth, not permission to expose it.
- **ZAP needs the container.** Without `ZAP_API_KEY` the scanner runs its twelve checks and records `not_configured`.
- **Dependencies were audited and upgraded.** `pip-audit` on `backend/requirements.txt` now reports **0 advisories** across 38 packages, after moving FastAPI 0.115.6 → 0.162.5, Starlette 0.41.3 → 1.7.0, PyJWT 2.10.1 → 2.15.1 and cryptography 44.0.0 → 51.0.1. `npm audit --omit=dev` reports **0 vulnerabilities** after react-router-dom 6.30.1 → 7.18.8. Ten advisories remain in **dev-only** tooling (vitest, playwright, esbuild, parse5); clearing them needs `npm audit fix --force`, which changes the test runner, so it is left as a deliberate open item rather than a silent break. Before the upgrade, `pip-audit` reported 3 packages with advisories and `npm audit --omit=dev` reported 3 high.
- **A react-router v7 upgrade changes nothing visible** but is a major version: the type check, the 14 vitest tests and the eleven-screen Playwright pass were re-run after it.
- **Two concurrency gates need PostgreSQL** and are skipped in the SQLite harness.
- **Not built:** multi-region anything, email delivery, real 3-D Secure, a mobile app.

## Decisions worth reading

Full log in `DECISIONS.md`; the ones that shaped the design:

1. **Client-sent `role` or `merchant_id` on registration is rejected, not ignored** (`extra="forbid"` → 422). Silently dropping a field hides an attack; rejecting it names it.
2. **A locked account returns the same 401 as a wrong password.** The reason goes to the audit log. Slightly worse UX, no account enumeration.
3. **An unknown email still costs a real Argon2 verification** against a dummy hash, so timing does not reveal which emails exist.
4. **Authorisation reads the role from the database, not the token.** A demotion is immediate.
5. **The refresh cookie is scoped to `/api/v1/auth`.** It is only ever needed there, so it is not attached to payment calls.
6. **Cross-tenant access returns 404, not 403.** A 403 confirms the object exists.
7. **The outbox is a table in the same transaction as the state change**, not a message published after commit. A crash between commit and publish would otherwise lose the webhook.
8. **The audit chain is verified from genesis on demand**, and the table has a trigger that rejects updates and deletes. Application-level append-only is a promise; a trigger is a guarantee.
9. **A scanner check that cannot run is an error.** A scan of an unreachable target fails loudly rather than reporting "0 findings".
10. **ZAP is optional and never faked.** `not_configured` is a truthful state, and it is what the dashboard shows.

## Repository layout

```
backend/app/          FastAPI application
  api/                routers (auth, payments, webhooks, scans, findings, audit, users, health)
  core/               config, crypto, db, permissions, rate limit, flaws, redaction, middleware
  models/             SQLAlchemy 2 models
  services/           payments, idempotency, webhooks, audit, test cards
  scanner/            checks, runner, merge, fingerprint, severity, ZAP client, report export
backend/tests/        unit/ (360) and smoke/ (112) suites
backend/alembic/      4 revisions
frontend/src/         React + TypeScript dashboard (pages, api client, auth, components)
frontend/shots.mjs    Playwright screenshot pass used for the images above
merchant_mock/        webhook receiver with signature verification and de-duplication
zap/                  Automation Framework plan
docker-compose.yml    db, api, worker, frontend, merchant_mock, lab_db, lab_api, zap
PROGRESS.md           what is done, what is next, every assumption
DECISIONS.md          every place the specification left a choice open
```

Built to a specification written by [@captainJS](https://github.com/captainJS), Dec 22, 2026.
