"""Read-only database queries behind the dashboard pages.

Kept apart from the routes so each one can be tested on its own. All of them use the
ORM, so every value is sent to PostgreSQL as a bound parameter (no SQL injection).
"""

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import Select, and_, func, select
from sqlalchemy.orm import Session

from app.matching.score import BAND_FLOORS, Band
from app.models import (
    Alert,
    AlertStatus,
    Asset,
    FeedRun,
    FeedSource,
    Ioc,
    Match,
    MatchStatus,
    Organisation,
    RunStatus,
    Threat,
)

PAGE_SIZE = 50
ALERTABLE = (MatchStatus.MATCHED.value, MatchStatus.CONFIRMED.value)


# ------------------------------------------------------------------ overview


@dataclass
class Overview:
    organisations: int = 0
    assets: int = 0
    matches_by_band: dict[Band, int] = field(default_factory=dict)
    needs_review: int = 0
    alerts_sent_week: int = 0
    alerts_failed: int = 0


def score_range(level: Band) -> tuple[int, int]:
    """The [low, high] scores of a band, e.g. HIGH -> (60, 79)."""
    floors = {b: floor for floor, b in BAND_FLOORS} | {Band.LOW: 0}
    ordered = [Band.LOW, Band.MEDIUM, Band.HIGH, Band.CRITICAL]
    index = ordered.index(level)
    top = floors[ordered[index + 1]] - 1 if index + 1 < len(ordered) else 100
    return floors[level], top


def overview(db: Session, now: datetime | None = None) -> Overview:
    now = now or datetime.now(UTC)
    result = Overview(
        organisations=db.scalar(select(func.count()).select_from(Organisation)) or 0,
        assets=db.scalar(select(func.count()).select_from(Asset)) or 0,
    )
    for level in Band:
        low, high = score_range(level)
        result.matches_by_band[level] = db.scalar(
            select(func.count()).select_from(Match).where(
                Match.status.in_(ALERTABLE), Match.score.between(low, high)
            )
        ) or 0  # fmt: skip
    result.needs_review = db.scalar(
        select(func.count()).select_from(Match).where(Match.status == MatchStatus.NEEDS_REVIEW)
    ) or 0  # fmt: skip
    result.alerts_sent_week = db.scalar(
        select(func.count()).select_from(Alert).where(
            Alert.status == AlertStatus.SENT, Alert.sent_at >= now - timedelta(days=7)
        )
    ) or 0  # fmt: skip
    result.alerts_failed = db.scalar(
        select(func.count()).select_from(Alert).where(Alert.status == AlertStatus.FAILED)
    ) or 0  # fmt: skip
    return result


# ------------------------------------------------------------------ feeds


@dataclass
class FeedStatus:
    source: str
    latest: FeedRun | None
    last_success_at: datetime | None


def feed_statuses(db: Session) -> list[FeedStatus]:
    """Each source's latest run and the time of its last success."""
    statuses = []
    for source in FeedSource:
        latest = db.scalar(
            select(FeedRun).where(FeedRun.source == source).order_by(FeedRun.started_at.desc())
        )
        last_success = db.scalar(
            select(func.max(FeedRun.finished_at)).where(
                FeedRun.source == source,
                FeedRun.status.in_([RunStatus.SUCCESS, RunStatus.PARTIAL]),
            )
        )
        statuses.append(FeedStatus(source.value, latest, last_success))
    return statuses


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


# ------------------------------------------------------------------ organisations


@dataclass(frozen=True)
class OrganisationRow:
    organisation: Organisation
    assets: int
    matches: int
    needs_review: int


def organisation_rows(db: Session) -> list[OrganisationRow]:
    assets = select(func.count()).where(Asset.organisation_id == Organisation.id).scalar_subquery()
    matches = (
        select(func.count())
        .where(Match.organisation_id == Organisation.id, Match.status.in_(ALERTABLE))
        .scalar_subquery()
    )
    review = (
        select(func.count())
        .where(Match.organisation_id == Organisation.id, Match.status == "needs_review")
        .scalar_subquery()
    )
    rows = db.execute(select(Organisation, assets, matches, review).order_by(Organisation.name))
    return [OrganisationRow(org, a, m, r) for org, a, m, r in rows]


def match_counts_by_asset(db: Session, organisation_id: int) -> dict[int, int]:
    rows = db.execute(
        select(Match.asset_id, func.count())
        .where(Match.organisation_id == organisation_id, Match.status.in_(ALERTABLE))
        .group_by(Match.asset_id)
    )
    return {asset_id: count for asset_id, count in rows}


# ------------------------------------------------------------------ matches


@dataclass(frozen=True)
class MatchFilters:
    organisation_id: int | None = None
    status: MatchStatus | None = None
    band: Band | None = None
    page: int = 1


@dataclass(frozen=True)
class MatchRow:
    match: Match
    organisation: Organisation
    asset: Asset
    threat: Threat


def _filtered(query: Select, filters: MatchFilters) -> Select:
    if filters.organisation_id is not None:
        query = query.where(Match.organisation_id == filters.organisation_id)
    if filters.status is not None:
        query = query.where(Match.status == filters.status.value)
    if filters.band is not None:
        low, high = score_range(filters.band)
        query = query.where(Match.score.between(low, high))
    return query


def match_rows(db: Session, filters: MatchFilters) -> tuple[list[MatchRow], int]:
    """One page of matches (highest score first) and the total number matching."""
    joined = (
        select(Match, Organisation, Asset, Threat)
        .join(Organisation, Match.organisation_id == Organisation.id)
        .join(Asset, Match.asset_id == Asset.id)
        .join(Threat, Match.threat_id == Threat.id)
    )
    total = db.scalar(_filtered(select(func.count()).select_from(Match), filters)) or 0
    rows = db.execute(
        _filtered(joined, filters)
        .order_by(Match.score.desc(), Threat.published_at.desc(), Match.id)
        .limit(PAGE_SIZE)
        .offset((max(filters.page, 1) - 1) * PAGE_SIZE)
    )
    return [MatchRow(*row) for row in rows], total


def match_row(db: Session, match_id: int) -> MatchRow | None:
    row = db.execute(
        select(Match, Organisation, Asset, Threat)
        .join(Organisation, Match.organisation_id == Organisation.id)
        .join(Asset, Match.asset_id == Asset.id)
        .join(Threat, Match.threat_id == Threat.id)
        .where(Match.id == match_id)
    ).first()
    return MatchRow(*row) if row else None


# ------------------------------------------------------------------ alerts


def alert_rows(
    db: Session, organisation_id: int | None = None, limit: int = 100
) -> list[tuple[Alert, Organisation]]:
    query = select(Alert, Organisation).join(
        Organisation, and_(Alert.organisation_id == Organisation.id)
    )
    if organisation_id is not None:
        query = query.where(Alert.organisation_id == organisation_id)
    rows = db.execute(query.order_by(Alert.id.desc()).limit(limit))
    return [(alert, org) for alert, org in rows]


def organisation_choices(db: Session) -> list[tuple[int, str]]:
    """(id, name) pairs for filter drop-downs."""
    return [(i, n) for i, n in db.execute(select(Organisation.id, Organisation.name)
                                          .order_by(Organisation.name))]  # fmt: skip
