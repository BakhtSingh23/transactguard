"""Background worker: webhook delivery now, scan jobs from phase 5."""

from __future__ import annotations

import asyncio
import logging
import signal

from app import __version__
from app.core.config import ConfigError, get_settings
from app.core.db import get_database
from app.core.redaction import install_redaction
from app.services.webhooks import process_due_deliveries

logger = logging.getLogger("transactguard.worker")

POLL_INTERVAL_SECONDS = 5.0
BATCH_SIZE = 10


async def run(stop: asyncio.Event) -> None:
    settings = get_settings()
    database = get_database()
    logger.info(
        "worker started version=%s mode=%s database=%s",
        __version__,
        settings.APP_MODE,
        "postgres" if settings.database_is_postgres else "sqlite",
    )
    try:
        while not stop.is_set():
            try:
                processed = await process_due_deliveries(
                    database.session_factory, limit=BATCH_SIZE
                )
                if processed:
                    logger.info("delivered %s webhook(s)", processed)
            except Exception:  # a bad delivery must not kill the worker
                logger.exception("webhook delivery pass failed")
            try:
                await asyncio.wait_for(stop.wait(), timeout=POLL_INTERVAL_SECONDS)
            except asyncio.TimeoutError:
                continue
    finally:
        await database.dispose()
        logger.info("worker stopped")


def main() -> None:
    try:
        settings = get_settings()
    except ConfigError as exc:
        raise SystemExit(str(exc)) from exc
    install_redaction(settings.LOG_LEVEL)

    stop = asyncio.Event()

    def _handle(signum: int, _frame) -> None:
        logger.info("signal %s received, shutting down", signum)
        stop.set()

    signal.signal(signal.SIGTERM, _handle)
    signal.signal(signal.SIGINT, _handle)
    asyncio.run(run(stop))


if __name__ == "__main__":
    main()
