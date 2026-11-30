"""Delete data we no longer need (data minimisation). Run daily by the worker.

| Data                  | Kept for                                   |
|-----------------------|--------------------------------------------|
| ThreatFox IOCs        | IOC_RETENTION_DAYS (180) after last seen   |
| Feed runs             | FEED_RUN_RETENTION_DAYS (180); each source's latest run is always kept |
| Sessions              | until they expire (SESSION_* settings)     |
| Sign-in attempts      | 1 day                                      |
| Alerts                | kept: they are the record of what was sent |

Threats, matches and organisations are not deleted here: they are the product's data.
"""

import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session, sessionmaker

from app.auth.ratelimit import KEEP_ATTEMPTS
from app.auth.sessions import delete_expired_sessions
from app.config import Settings
from app.models import FeedRun, Ioc, LoginAttempt

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Purged:
    iocs: int
    feed_runs: int
    sessions: int
    login_attempts: int


def purge_old_data(
    session_factory: sessionmaker[Session], settings: Settings, now: datetime | None = None
) -> Purged:
    """Delete everything past its retention period, in one transaction."""
    now = now or datetime.now(UTC)
    ioc_cutoff = now - timedelta(days=settings.ioc_retention_days)
    run_cutoff = now - timedelta(days=settings.feed_run_retention_days)
    latest_per_source = select(func.max(FeedRun.id)).group_by(FeedRun.source)
    with session_factory() as db, db.begin():
        iocs = db.execute(
            delete(Ioc).where(func.coalesce(Ioc.last_seen_at, Ioc.first_seen_at) < ioc_cutoff)
        ).rowcount
        old_runs = delete(FeedRun).where(
            FeedRun.started_at < run_cutoff, FeedRun.id.not_in(latest_per_source)
        )
        runs = db.execute(old_runs).rowcount
        sessions = delete_expired_sessions(db, settings, now)
        attempts = db.execute(
            delete(LoginAttempt).where(LoginAttempt.created_at < now - KEEP_ATTEMPTS)
        ).rowcount
    purged = Purged(iocs or 0, runs or 0, sessions, attempts or 0)
    logger.info("Retention: deleted %s IOCs, %s feed runs, %s sessions, %s sign-in attempts",
                purged.iocs, purged.feed_runs, purged.sessions, purged.login_attempts)  # fmt: skip
    return purged
