"""Background worker: collects every feed on its own schedule, matches, and alerts.

Run with: python -m app.worker

Each feed is a separate scheduled job, so a slow or failing feed never delays
or breaks the others (and failures are recorded in feed_runs, not raised).
Matching runs whenever a matchable feed brings new or changed threats, and once a
day regardless, because risk scores depend on how old a threat is. Each matching run
is followed by alerting (first summaries, immediate alerts, retries); the digest has
its own weekly schedule.
"""

import logging
import signal
from datetime import datetime, timedelta
from types import FrameType

from apscheduler.schedulers.blocking import BlockingScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger

from app.alerting.mailer import SmtpMailer
from app.alerting.store import run_alerts
from app.attack.sync import sync_attack, sync_is_due
from app.clock import LOCAL_TZ
from app.collectors import COLLECTORS, run_collector
from app.collectors.http import build_client
from app.config import Settings, get_settings
from app.db import check_database, get_engine, get_session_factory
from app.log_config import configure_logging
from app.matching.store import match_all
from app.models import AlertKind
from app.retention import purge_old_data

# Explicit name: when run as `python -m app.worker`, __name__ would be "__main__".
logger = logging.getLogger("app.worker")

TIMEZONE = LOCAL_TZ
JITTER_SECONDS = 300  # spread requests out a little, rather than always on the hour
STARTUP_STAGGER_SECONDS = 15  # first runs at start-up are spaced apart
MATCHABLE_COLLECTORS = frozenset({"kev", "asd"})  # ThreatFox IOCs never name products


def collect_job(name: str) -> None:
    """Scheduled job: run one collector (it records its own outcome in feed_runs).

    If it brought new or changed threats, match them straight away.
    """
    settings = get_settings()
    with build_client(settings) as client:
        summary = run_collector(COLLECTORS[name](settings, client), get_session_factory())
    if name in MATCHABLE_COLLECTORS and summary.items_new + summary.items_updated > 0:
        match_job()


def match_job() -> None:
    """Scheduled job: re-match every organisation. Errors are logged, never raised."""
    try:
        summaries = match_all(get_session_factory(), get_settings())
    except Exception:
        logger.exception("Matching failed")
        return
    logger.info(
        "Matched %s organisations: %s matches, %s new, %s need review",
        len(summaries),
        sum(s.total for s in summaries),
        sum(s.new for s in summaries),
        sum(s.needs_review for s in summaries),
    )
    alert_job()


def alert_job(kind: AlertKind | None = None) -> None:
    """Scheduled job: send due alerts (or the digest). Errors are logged, never raised."""
    settings = get_settings()
    try:
        runs = run_alerts(get_session_factory(), settings, SmtpMailer(settings), kind=kind)
    except Exception:
        logger.exception("Alerting failed")
        return
    logger.info(
        "Alerts (%s): %s created, %s sent, %s failed",
        kind.value if kind else "immediate",
        sum(r.created is not None for r in runs),
        sum(r.sent for r in runs),
        sum(r.failed for r in runs),
    )


def collector_interval_hours(settings: Settings) -> dict[str, int]:
    """How often each collector runs, from settings."""
    return {
        "kev": settings.kev_interval_hours,
        "asd": settings.asd_interval_hours,
        "threatfox": settings.threatfox_interval_hours,
    }


def attack_job() -> None:
    """Scheduled job: refresh MITRE ATT&CK if the stored copy is older than the interval."""
    settings = get_settings()
    if not sync_is_due(get_session_factory(), settings):
        logger.info("MITRE ATT&CK is up to date; not downloading")
        return
    with build_client(settings) as client:
        sync_attack(settings, client, get_session_factory())


def retention_job() -> None:
    """Scheduled job: delete data past its retention period. Errors are logged."""
    try:
        purge_old_data(get_session_factory(), get_settings())
    except Exception:
        logger.exception("Retention job failed")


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
            # Run however late (e.g. the laptop was asleep): with coalesce, several missed
            # runs become one. A 1-hour limit here once skipped KEV for a whole day.
            misfire_grace_time=None,
            replace_existing=True,
        )

    # After the collectors' first runs, so start-up matching sees fresh data.
    first_match: dict[str, datetime] = {}
    if settings.collect_on_startup:
        delay = STARTUP_STAGGER_SECONDS * (len(collector_interval_hours(settings)) + 1)
        first_match["next_run_time"] = now + timedelta(seconds=delay)
    scheduler.add_job(
        match_job,
        IntervalTrigger(hours=settings.match_interval_hours, timezone=TIMEZONE),
        id="match",
        **first_match,
        max_instances=1,
        coalesce=True,
        misfire_grace_time=None,  # however late, as for the collectors
        replace_existing=True,
    )

    first_attack: dict[str, datetime] = {}
    if settings.collect_on_startup:
        delay = STARTUP_STAGGER_SECONDS * (len(collector_interval_hours(settings)) + 2)
        first_attack["next_run_time"] = now + timedelta(seconds=delay)
    scheduler.add_job(
        attack_job,
        # Checked daily; it only downloads when the copy is older than ATTACK_INTERVAL_HOURS.
        IntervalTrigger(hours=24, jitter=JITTER_SECONDS, timezone=TIMEZONE),
        id="attack",
        **first_attack,
        max_instances=1,
        coalesce=True,
        misfire_grace_time=6 * 3600,
        replace_existing=True,
    )

    scheduler.add_job(
        retention_job,
        CronTrigger(hour=3, timezone=TIMEZONE),  # 3am Darwin: quiet time
        id="retention",
        max_instances=1,
        coalesce=True,
        misfire_grace_time=24 * 3600,
        replace_existing=True,
    )

    scheduler.add_job(
        alert_job,
        CronTrigger(
            day_of_week=settings.alert_digest_day, hour=settings.alert_digest_hour,
            timezone=TIMEZONE,
        ),
        args=[AlertKind.DIGEST],
        id="digest",
        max_instances=1,
        coalesce=True,
        misfire_grace_time=6 * 3600,  # e.g. the laptop was asleep at 8am: still send it
        replace_existing=True,
    )  # fmt: skip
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
