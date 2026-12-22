"""TransactGuard API application factory."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app import __version__
from app.api import health
from app.api.router import api_router
from app.core.config import ConfigError, Settings, get_settings
from app.core.db import get_database
from app.core.errors import install_error_handlers
from app.core.flaws import FlawSet
from app.core.flawstate import set_flaws
from app.core.middleware import BodySizeLimitMiddleware, RequestContextMiddleware
from app.core.redaction import install_redaction

logger = logging.getLogger("transactguard")


def create_app(settings: Settings | None = None) -> FastAPI:
    try:
        settings = settings or get_settings()
    except ConfigError as exc:
        # Stop at startup with a clear message instead of failing on first use.
        raise SystemExit(str(exc)) from exc

    flaws = FlawSet.from_settings(settings)
    if flaws.any_enabled() and settings.APP_MODE != "lab":
        raise SystemExit(
            "TransactGuard refuses to start: lab flaw switch(es) "
            f"{', '.join(flaws.enabled_switches)} are on but APP_MODE is "
            f"{settings.APP_MODE!r}. Deliberate vulnerabilities are allowed only "
            "with APP_MODE=lab."
        )

    set_flaws(flaws)
    install_redaction(settings.LOG_LEVEL)
    if settings.database_is_sqlite:
        logger.warning(
            "DATABASE_URL points at SQLite. This is supported only for the local "
            "smoke harness; the real deployment must use PostgreSQL."
        )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        logger.info(
            "startup mode=%s version=%s database=%s",
            settings.APP_MODE,
            __version__,
            "postgres" if settings.database_is_postgres else "sqlite",
        )
        yield
        database = get_database()
        await database.dispose()

    app = FastAPI(
        title="TransactGuard",
        version=__version__,
        description="Simulated payment gateway with an API security scanner.",
        lifespan=lifespan,
        docs_url="/docs" if settings.APP_MODE != "production" else None,
        redoc_url=None,
        openapi_url="/openapi.json" if settings.APP_MODE != "production" else None,
    )
    app.state.settings = settings
    app.state.flaws = flaws

    misconfigured = flaws.enabled("FLAW_MISCONFIG")
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"] if misconfigured else settings.cors_origins,
        allow_credentials=not misconfigured,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "Idempotency-Key", "X-Request-ID"],
        expose_headers=["X-Request-ID", "Retry-After"],
        max_age=600,
    )
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.MAX_BODY_BYTES)
    app.add_middleware(
        RequestContextMiddleware,
        enable_hsts=settings.APP_MODE == "production",
        enable_security_headers=not misconfigured,
    )

    install_error_handlers(app, verbose=misconfigured)
    if settings.APP_MODE == "lab":
        # Lab-only surface: the vulnerable search, the debug route and the
        # unsigned webhook receiver. Mounted first so /payments/search is not
        # captured by the /payments/{payment_id} route. Never mounted in the
        # main application.
        from app.api import lab

        app.include_router(lab.router)
    app.include_router(api_router)
    # Health checks answer at the root as well, for container probes.
    app.include_router(health.router)
    return app


# Uvicorn loads this as a factory: `uvicorn app.main:create_app --factory`.
# Building the app at import time would raise SystemExit on a bad config during
# an unrelated import (tests, Alembic), which is worse than a clear startup error.
