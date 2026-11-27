"""The collector pipeline shared by every feed: fetch → validate → upsert → record a run.

A concrete collector only has to say *how to get and parse* its feed. Everything
else (bookkeeping, idempotent storage, error isolation) lives here, once.
"""

import logging
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, ClassVar

import httpx2
from pydantic import ValidationError
from sqlalchemy import select, update
from sqlalchemy.orm import Session, sessionmaker

from app.collectors.http import FetchError
from app.collectors.text import content_hash
from app.config import Settings
from app.models import FeedRun, FeedSource, Ioc, RunStatus, Threat

logger = logging.getLogger(__name__)

StoredModel = type[Threat] | type[Ioc]
LOOKUP_BATCH_SIZE = 1000


class CollectorError(Exception):
    """A feed was fetched but its content was unusable. Message is safe to store."""


@dataclass
class ParseResult:
    """What a collector extracted from its feed."""

    rows: list[dict[str, Any]] = field(default_factory=list)  # ready for the DB model
    invalid: int = 0  # records skipped because they failed validation

    @property
    def seen(self) -> int:
        return len(self.rows) + self.invalid


@dataclass(frozen=True)
class RunSummary:
    """Plain result of one run, safe to use after the DB session is closed."""

    source: str
    status: RunStatus
    items_seen: int = 0
    items_new: int = 0
    items_updated: int = 0
    items_invalid: int = 0
    error: str | None = None


class Collector(ABC):
    """Base class for one data source."""

    source: ClassVar[FeedSource]
    model: ClassVar[StoredModel]

    def __init__(self, settings: Settings, client: httpx2.Client) -> None:
        self.settings = settings
        self.client = client

    def skip_reason(self) -> str | None:
        """Return why this collector can't run (e.g. missing key), or None if it can."""
        return None

    def secret_values(self) -> list[str]:
        """Secrets that must never appear in stored error messages."""
        return []

    @abstractmethod
    def collect(self) -> ParseResult:
        """Download the feed(s) and return validated rows."""


def utc_now() -> datetime:
    return datetime.now(UTC)


def describe_error(exc: Exception, secrets: Iterable[str] = ()) -> str:
    """Turn an exception into a short message that is safe to store and show."""
    if isinstance(exc, FetchError | CollectorError):
        message = str(exc)
    elif isinstance(exc, ValidationError):
        message = f"feed failed validation ({exc.error_count()} errors)"
    else:
        # Unexpected errors: only the type; details go to the worker log.
        message = f"unexpected error: {exc.__class__.__name__}"
    for secret in secrets:
        if secret:
            message = message.replace(secret, "[redacted]")
    return message[:500]


def upsert_rows(
    session: Session, model: StoredModel, source: str, rows: list[dict[str, Any]], now: datetime
) -> tuple[int, int]:
    """Insert new rows and update changed ones. Returns (new, updated).

    Idempotent: running the same feed twice changes nothing the second time,
    because unchanged rows have the same `content_hash` and are skipped.
    """
    if not rows:
        return 0, 0
    for row in rows:
        row["content_hash"] = content_hash(row["raw"])

    # Look up hashes of the rows we already have (in batches, to keep queries small).
    ids = [row["external_id"] for row in rows]
    existing: dict[str, str] = {}
    for start in range(0, len(ids), LOOKUP_BATCH_SIZE):
        batch = ids[start : start + LOOKUP_BATCH_SIZE]
        query = select(model.external_id, model.content_hash).where(
            model.source == source, model.external_id.in_(batch)
        )
        existing.update({external_id: digest for external_id, digest in session.execute(query)})

    new_rows = [row for row in rows if row["external_id"] not in existing]
    changed = [
        row for row in rows
        if row["external_id"] in existing and existing[row["external_id"]] != row["content_hash"]
    ]  # fmt: skip

    for row in new_rows:
        session.add(model(source=source, **row))
    for row in changed:
        session.execute(
            update(model)
            .where(model.source == source, model.external_id == row["external_id"])
            .values(**row, updated_at=now)
        )
    return len(new_rows), len(changed)


def _dedupe(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Keep the last row for each external_id (feeds occasionally repeat an item)."""
    return list({row["external_id"]: row for row in rows}.values())


def run_collector(
    collector: Collector,
    session_factory: sessionmaker[Session],
    clock: Callable[[], datetime] = utc_now,
) -> RunSummary:
    """Run one collector end to end and record the outcome in feed_runs.

    Never raises: a failing feed is recorded as FAILED so other feeds keep running.
    """
    source = collector.source.value
    with session_factory() as session:
        run = FeedRun(source=source, status=RunStatus.RUNNING, started_at=clock())
        session.add(run)
        session.commit()  # visible as "running" while we work
        run_id = run.id

    summary = _execute(collector, session_factory, clock)

    with session_factory() as session:
        session.execute(
            update(FeedRun)
            .where(FeedRun.id == run_id)
            .values(
                status=summary.status,
                finished_at=clock(),
                items_seen=summary.items_seen,
                items_new=summary.items_new,
                items_updated=summary.items_updated,
                items_invalid=summary.items_invalid,
                error=summary.error,
            )
        )
        session.commit()

    logger.info(
        "%s run finished: status=%s seen=%s new=%s updated=%s invalid=%s%s",
        source, summary.status, summary.items_seen, summary.items_new,
        summary.items_updated, summary.items_invalid,
        f" error={summary.error}" if summary.error else "",
    )  # fmt: skip
    return summary


def _execute(
    collector: Collector, session_factory: sessionmaker[Session], clock: Callable[[], datetime]
) -> RunSummary:
    """Do the actual work; translate every outcome into a RunSummary."""
    source = collector.source.value
    reason = collector.skip_reason()
    if reason:
        return RunSummary(source, RunStatus.SKIPPED, error=reason)

    try:
        result = collector.collect()
        if result.seen and not result.rows:
            raise CollectorError(f"all {result.invalid} records failed validation")
        rows = _dedupe(result.rows)
        with session_factory() as session, session.begin():  # one transaction: all or nothing
            new, updated = upsert_rows(session, collector.model, source, rows, clock())
    except Exception as exc:  # isolate failures: one bad feed must not stop the others
        logger.error("%s collection failed", source, exc_info=True)
        return RunSummary(
            source, RunStatus.FAILED, error=describe_error(exc, collector.secret_values())
        )

    status = RunStatus.PARTIAL if result.invalid else RunStatus.SUCCESS
    error = f"{result.invalid} invalid records skipped" if result.invalid else None
    return RunSummary(
        source, status, items_seen=result.seen, items_new=new, items_updated=updated,
        items_invalid=result.invalid, error=error,
    )  # fmt: skip
