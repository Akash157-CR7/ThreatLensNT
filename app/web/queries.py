"""Read-only database queries shared by the dashboard pages.

All of them use the ORM, so every value is sent to PostgreSQL as a bound parameter (no
SQL injection). The plain-English views for the redesigned pages are in dashboard.py.
"""

from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.matching.score import BAND_FLOORS, Band
from app.models import Alert, FeedRun, Ioc, Organisation


def score_range(level: Band) -> tuple[int, int]:
    """The [low, high] scores of a band, e.g. HIGH -> (60, 79)."""
    floors = {b: floor for floor, b in BAND_FLOORS} | {Band.LOW: 0}
    ordered = [Band.LOW, Band.MEDIUM, Band.HIGH, Band.CRITICAL]
    index = ordered.index(level)
    top = floors[ordered[index + 1]] - 1 if index + 1 < len(ordered) else 100
    return floors[level], top


def recent_runs(db: Session, limit: int = 20) -> Sequence[FeedRun]:
    return db.scalars(select(FeedRun).order_by(FeedRun.started_at.desc()).limit(limit)).all()


def malware_this_week(
    db: Session, now: datetime | None = None, limit: int = 10
) -> list[tuple[str, int]]:
    """The malware families with the most new ThreatFox IOCs in the last 7 days."""
    since = (now or datetime.now(UTC)) - timedelta(days=7)
    name = Ioc.malware_printable
    rows = db.execute(
        select(name, func.count())
        .where(Ioc.first_seen_at >= since, name.is_not(None), name != "Unknown malware")
        .group_by(name)
        .order_by(func.count().desc(), name)
        .limit(limit)
    )
    return [(family, count) for family, count in rows]


def alert_rows(
    db: Session, organisation_id: int | None = None, limit: int = 100
) -> list[tuple[Alert, Organisation]]:
    """Emails, newest first, with the business each went to."""
    query = select(Alert, Organisation).join(Organisation, Alert.organisation_id == Organisation.id)
    if organisation_id is not None:
        query = query.where(Alert.organisation_id == organisation_id)
    rows = db.execute(query.order_by(Alert.id.desc()).limit(limit))
    return [(alert, org) for alert, org in rows]
