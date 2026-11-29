"""Load matching inputs from the database, score the results and save them.

Re-running is safe and cheap:
- an (asset, threat) pair is stored once and updated in place;
- unreviewed matches that no longer apply (e.g. an alias was fixed) are removed;
- a person's decision (confirmed / dismissed) is never changed or removed.

Two runs for the same organisation (the worker and the CLI, say) never interleave:
each takes a PostgreSQL advisory lock for that organisation until it commits.
The caller commits, except in `match_all`, which commits once per organisation.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.inventory.store import load_alias_table
from app.matching.engine import AssetInput, Candidate, Matcher, ThreatInput, Thresholds
from app.matching.score import Band, ScoreInput, band, risk_score
from app.models import (
    HUMAN_STATUSES,
    Asset,
    FeedSource,
    Match,
    MatchMethod,
    MatchStatus,
    Organisation,
    Threat,
)

LOCK_NAMESPACE = 4204  # arbitrary; first key of pg_advisory_xact_lock(namespace, org id)
MAX_REASON = 500  # matches.reason column size


@dataclass(frozen=True)
class ScoredMatch:
    """A candidate with its status, risk score and the records it links."""

    asset: AssetInput
    threat: ThreatInput
    method: MatchMethod
    confidence: float
    reason: str
    status: MatchStatus
    score: int

    @property
    def band(self) -> Band:
        return band(self.score)

    @property
    def key(self) -> tuple[int, int]:
        return (self.asset.id, self.threat.id)


@dataclass
class MatchSummary:
    """What one run did for one organisation."""

    organisation_id: int
    total: int = 0
    new: int = 0
    updated: int = 0
    unchanged: int = 0
    removed: int = 0
    needs_review: int = 0


def thresholds_from(settings: Settings) -> Thresholds:
    return Thresholds(settings.match_min_confidence, settings.match_auto_confidence)


def load_threats(session: Session) -> list[ThreatInput]:
    """Every matchable threat, without the bulky `raw` column."""
    rows = session.execute(
        select(
            Threat.id, Threat.source, Threat.external_id, Threat.title, Threat.description,
            Threat.vendor, Threat.product, Threat.ransomware_flag, Threat.published_at,
            Threat.severity,
        ).order_by(Threat.id)
    )  # fmt: skip
    return [ThreatInput(*row) for row in rows]


def load_assets(session: Session, organisation_id: int) -> list[AssetInput]:
    rows = session.execute(
        select(Asset.id, Asset.organisation_id, Asset.vendor, Asset.product, Asset.version)
        .where(Asset.organisation_id == organisation_id)
        .order_by(Asset.id)
    )
    return [AssetInput(*row) for row in rows]


def build_matcher(session: Session, settings: Settings) -> Matcher:
    """A matcher over every stored threat, with the current alias table."""
    return Matcher(load_threats(session), load_alias_table(session), thresholds_from(settings))


def lock_organisation(session: Session, organisation_id: int) -> None:
    """Wait until no other transaction is matching this organisation."""
    session.execute(select(func.pg_advisory_xact_lock(LOCK_NAMESPACE, organisation_id)))


def score_matches(
    candidates: Sequence[Candidate],
    assets: Sequence[AssetInput],
    matcher: Matcher,
    decided: dict[tuple[int, int], str],
    today: date,
) -> list[ScoredMatch]:
    """Attach status and score to each candidate, highest score first.

    `decided` holds a person's earlier decisions, which win over the engine.
    """
    by_id = {asset.id: asset for asset in assets}
    scored = []
    for c in candidates:
        threat = matcher.threats[c.threat_id]
        computed = matcher.thresholds.status(c.confidence)
        if computed is None:  # pragma: no cover - the matcher already filtered these
            continue
        status = MatchStatus(decided.get((c.asset_id, c.threat_id), computed))
        score = risk_score(
            ScoreInput(
                in_kev=threat.source == FeedSource.CISA_KEV,
                ransomware=threat.ransomware,
                published_at=threat.published_at,
                severity=threat.severity,
                confidence=c.confidence,
            ),
            today,
        )
        scored.append(
            ScoredMatch(by_id[c.asset_id], threat, c.method, c.confidence,
                        c.reason[:MAX_REASON], status, score)
        )  # fmt: skip
    newest = datetime.min.replace(tzinfo=UTC)
    scored.sort(key=lambda m: (-m.score, -(m.threat.published_at or newest).timestamp(), m.key))
    return scored


def compute_matches(
    session: Session,
    organisation_id: int,
    matcher: Matcher,
    today: date | None = None,
) -> list[ScoredMatch]:
    """Every match for one organisation, scored, without saving anything."""
    assets = load_assets(session, organisation_id)
    decided = dict(
        ((asset_id, threat_id), status)
        for asset_id, threat_id, status in session.execute(
            select(Match.asset_id, Match.threat_id, Match.status).where(
                Match.organisation_id == organisation_id, Match.status.in_(HUMAN_STATUSES)
            )
        )
    )
    candidates = matcher.match(assets)
    return score_matches(candidates, assets, matcher, decided, today or datetime.now(UTC).date())


def save_matches(
    session: Session, organisation_id: int, scored: Sequence[ScoredMatch]
) -> MatchSummary:
    """Make the stored matches for one organisation agree with `scored`."""
    summary = MatchSummary(organisation_id, total=len(scored))
    existing = {
        (row.asset_id, row.threat_id): row
        for row in session.scalars(select(Match).where(Match.organisation_id == organisation_id))
    }
    now = datetime.now(UTC)
    for item in scored:
        values = {
            "method": item.method.value,
            "confidence": item.confidence,
            "score": item.score,
            "status": item.status.value,
            "reason": item.reason,
        }
        summary.needs_review += item.status is MatchStatus.NEEDS_REVIEW
        row = existing.pop(item.key, None)
        if row is None:
            session.add(
                Match(organisation_id=organisation_id, asset_id=item.asset.id,
                      threat_id=item.threat.id, **values)
            )  # fmt: skip
            summary.new += 1
            continue
        if any(getattr(row, name) != value for name, value in values.items()):
            for name, value in values.items():
                setattr(row, name, value)
            summary.updated += 1
        else:
            summary.unchanged += 1
        row.last_matched_at = now

    for row in existing.values():  # no longer found by the engine
        if row.status not in HUMAN_STATUSES:
            session.delete(row)
            summary.removed += 1
    session.flush()
    return summary


def match_organisation(
    session: Session,
    organisation_id: int,
    matcher: Matcher,
    today: date | None = None,
) -> MatchSummary:
    """Lock, compute and save one organisation's matches. The caller commits."""
    lock_organisation(session, organisation_id)
    scored = compute_matches(session, organisation_id, matcher, today)
    return save_matches(session, organisation_id, scored)


def match_all(
    session_factory: sessionmaker[Session],
    settings: Settings,
    organisation_ids: Sequence[int] | None = None,
) -> list[MatchSummary]:
    """Match every (or the given) organisation, committing each one separately."""
    with session_factory() as session:
        matcher = build_matcher(session, settings)
        ids = list(organisation_ids or session.scalars(
            select(Organisation.id).order_by(Organisation.id)
        ))  # fmt: skip

    summaries = []
    for organisation_id in ids:
        with session_factory() as session, session.begin():
            summaries.append(match_organisation(session, organisation_id, matcher))
    return summaries
