"""Background worker: collects every feed on its own schedule.

Run with: python -m app.worker

Each feed is a separate scheduled job, so a slow or failing feed never delays
or breaks the others (and failures are recorded in feed_runs, not raised).
"""

import logging
import signal
from datetime import datetime, timedelta
from types import FrameType
from zoneinfo import ZoneInfo

from apscheduler.schedulers.blocking import BlockingScheduler
from apscheduler.triggers.interval import IntervalTrigger

from app.collectors import COLLECTORS, run_collector
from app.collectors.http import build_client
from app.config import Settings, get_settings
from app.db import check_database, get_engine, get_session_factory
from app.log_config import configure_logging

# Explicit name: when run as `python -m app.worker`, __name__ would be "__main__".
logger = logging.getLogger("app.worker")

TIMEZONE = ZoneInfo("Australia/Darwin")
JITTER_SECONDS = 300  # spread requests out a little, rather than always on the hour
STARTUP_STAGGER_SECONDS = 15  # first runs at start-up are spaced apart


def collect_job(name: str) -> None:
    """Scheduled job: run one collector (it records its own outcome in feed_runs)."""
    settings = get_settings()
    with build_client(settings) as client:
        run_collector(COLLECTORS[name](settings, client), get_session_factory())


def collector_interval_hours(settings: Settings) -> dict[str, int]:
    """How often each collector runs, from settings."""
    return {
        "kev": settings.kev_interval_hours,
        "asd": settings.asd_interval_hours,
        "threatfox": settings.threatfox_interval_hours,
    }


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

    now = datetime.now(TIMEZONE)
    for position, (name, hours) in enumerate(collector_interval_hours(settings).items()):
        # Careful: in APScheduler 3, passing next_run_time=None *pauses* a job, so
        # we only pass it when we want an immediate first run.
        startup: dict[str, datetime] = {}
        if settings.collect_on_startup:
            startup["next_run_time"] = now + timedelta(
                seconds=STARTUP_STAGGER_SECONDS * (position + 1)
            )
        scheduler.add_job(
            collect_job,
            IntervalTrigger(hours=hours, jitter=JITTER_SECONDS, timezone=TIMEZONE),
            args=[name],
            id=f"collect_{name}",
            **startup,
            max_instances=1,
            coalesce=True,
            misfire_grace_time=3600,  # still run if up to an hour late (e.g. after sleep)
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
