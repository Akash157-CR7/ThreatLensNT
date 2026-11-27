"""Background worker: runs scheduled jobs (feed collection from Phase 2 onwards).

Run with: python -m app.worker
"""

import logging
import signal
from datetime import datetime
from types import FrameType
from zoneinfo import ZoneInfo

from apscheduler.schedulers.blocking import BlockingScheduler
from apscheduler.triggers.interval import IntervalTrigger

from app.config import Settings, get_settings
from app.db import check_database, get_engine
from app.log_config import configure_logging

# Explicit name: when run as `python -m app.worker`, __name__ would be "__main__".
logger = logging.getLogger("app.worker")

TIMEZONE = ZoneInfo("Australia/Darwin")


def heartbeat() -> None:
    """Log that the worker is alive and whether it can reach the database."""
    db_state = "ok" if check_database(get_engine()) else "unavailable"
    logger.info("Worker heartbeat: database=%s", db_state)


def build_scheduler(settings: Settings) -> BlockingScheduler:
    """Create the scheduler and register its jobs (without starting it)."""
    scheduler = BlockingScheduler(timezone=TIMEZONE)
    scheduler.add_job(
        heartbeat,
        IntervalTrigger(minutes=settings.worker_heartbeat_minutes, timezone=TIMEZONE),
        id="heartbeat",
        next_run_time=datetime.now(TIMEZONE),  # run once immediately at start-up
        max_instances=1,  # never run two copies of the same job at once
        coalesce=True,  # if runs were missed (e.g. laptop asleep), run once, not N times
        replace_existing=True,
    )
    return scheduler


def main() -> None:
    """Start the worker and block until it receives SIGTERM/SIGINT."""
    settings = get_settings()
    configure_logging(settings.log_level)
    scheduler = build_scheduler(settings)

    def stop(signum: int, _frame: FrameType | None) -> None:
        logger.info("Received signal %s, shutting down", signum)
        scheduler.shutdown(wait=False)

    # `docker stop` sends SIGTERM; handle it so jobs stop cleanly.
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    logger.info("Worker starting with jobs: %s", [job.id for job in scheduler.get_jobs()])
    scheduler.start()


if __name__ == "__main__":
    main()
