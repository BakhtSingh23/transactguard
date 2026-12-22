SHELL := /bin/bash
COMPOSE := docker compose

.PHONY: help setup up down seed test test-smoke test-ui e2e migrate logs scan ps

help:
	@echo "TransactGuard"
	@echo "  make setup   Copy .env.example to .env (if absent) and build images"
	@echo "  make up      Start db, api and worker; wait for health"
	@echo "  make seed    Load demo merchants, users and payments"
	@echo "  make test    Run the backend test suite against PostgreSQL"
	@echo "  make test-smoke  Run DB-less unit tests plus the SQLite API smoke suite"
	@echo "  make test-ui Run the frontend unit tests (vitest)"
	@echo "  make e2e     Run the Playwright demo (needs make up && make seed)"
	@echo "  make scan    Run a scanner job against the lab target (phase 5+)"
	@echo "  make down    Stop everything and remove volumes"
	@echo "  make logs    Follow api and worker logs"

setup:
	@if [ ! -f .env ]; then cp .env.example .env; echo "Created .env from .env.example - fill in JWT_SECRET, ENCRYPTION_KEY, POSTGRES_PASSWORD and SEED_PASSWORD."; else echo ".env already exists."; fi
	$(COMPOSE) build

up:
	$(COMPOSE) up -d --wait
	@echo "API:      http://127.0.0.1:8000/health"
	@echo "Docs:     http://127.0.0.1:8000/docs"

down:
	$(COMPOSE) down -v

seed:
	$(COMPOSE) run --rm api python -m app.seed

migrate:
	$(COMPOSE) run --rm api alembic upgrade head

test:
	$(COMPOSE) run --rm api pytest -q

test-smoke:
	cd backend && python -m pytest -q tests/unit tests/smoke

test-ui:
	cd frontend && npm run test

e2e:
	cd frontend && npm run e2e

scan:
	@echo "Scanner arrives in phase 5; see PROGRESS.md."

logs:
	$(COMPOSE) logs -f api worker

ps:
	$(COMPOSE) ps
