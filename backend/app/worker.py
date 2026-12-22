"""Background worker.

Phase 1 ships the process, its configuration checks and a clean shutdown path.
Job handling (webhook delivery in phase 4, scans in phase 5) is added by the
phase that needs it; until then the worker idles and says so, rather than
pretending to process a queue it does not have.
"""

from __future__ import annotations

import asyncio
import logging
import signal

from app import __version__
from app.core.config import ConfigError, get_settings
from app.core.db import get_database
from app.core.redaction import install_redaction

logger = logging.getLogger("transactguard.worker")

IDLE_INTERVAL_SECONDS = 5.0


async def run(stop: asyncio.Event) -> None:
    settings = get_settings()
    database = get_database()
    logger.info(
        "worker started version=%s mode=%s database=%s",
        __version__,
        settings.APP_MODE,
        "postgres" if settings.database_is_postgres else "sqlite",
    )
    logger.info("worker has no job handlers yet; webhooks arrive in phase 4")
    try:
        while not stop.is_set():
            try:
                await asyncio.wait_for(stop.wait(), timeout=IDLE_INTERVAL_SECONDS)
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
