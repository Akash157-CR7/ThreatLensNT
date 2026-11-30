"""Download ATT&CK and replace the stored copy, recording the run in feed_runs.

Runs weekly (ATT&CK is released a few times a year). The whole table is replaced in
one transaction, so the dashboard sees either the old copy or the new one, never half.
"""

import logging
from datetime import UTC, datetime, timedelta

import httpx2
from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session, sessionmaker

from app.attack.parse import AttackParseError, Software, parse_bundle
from app.collectors.base import RunSummary
from app.collectors.http import FetchError, RetryPolicy, fetch_bytes
from app.config import Settings
from app.models import AttackSoftware, AttackSoftwareTechnique, FeedRun, FeedSource, RunStatus

logger = logging.getLogger(__name__)


def sync_is_due(
    session_factory: sessionmaker[Session], settings: Settings, now: datetime | None = None
) -> bool:
    """True unless a sync succeeded within the last ATTACK_INTERVAL_HOURS.

    Lets the worker try at every start-up without re-downloading 55 MB each time.
    """
    with session_factory() as session:
        last = session.scalar(
            select(func.max(FeedRun.finished_at)).where(
                FeedRun.source == FeedSource.MITRE_ATTACK, FeedRun.status == RunStatus.SUCCESS
            )
        )
    now = now or datetime.now(UTC)
    return last is None or now - last >= timedelta(hours=settings.attack_interval_hours)


def store(session: Session, entries: list[Software]) -> None:
    """Replace every stored ATT&CK software entry. The caller commits."""
    session.execute(delete(AttackSoftware))  # techniques go too (ON DELETE CASCADE)
    for entry in entries:
        row = AttackSoftware(attack_id=entry.attack_id, name=entry.name, kind=entry.kind,
                             aliases=entry.aliases, url=entry.url)  # fmt: skip
        row.techniques = [
            AttackSoftwareTechnique(technique_id=t.attack_id, technique_name=t.name, url=t.url)
            for t in entry.techniques
        ]
        session.add(row)


def sync_attack(
    settings: Settings, client: httpx2.Client, session_factory: sessionmaker[Session]
) -> RunSummary:
    """Fetch, parse and store ATT&CK. Never raises: failures are recorded, like a feed."""
    source = FeedSource.MITRE_ATTACK.value
    with session_factory() as session:
        run = FeedRun(source=source, status=RunStatus.RUNNING, started_at=datetime.now(UTC))
        session.add(run)
        session.commit()
        run_id = run.id

    policy = RetryPolicy(max_attempts=settings.http_max_attempts)
    try:
        payload = fetch_bytes(client, settings.attack_url, max_bytes=settings.attack_max_bytes,
                              policy=policy)  # fmt: skip
        entries = parse_bundle(payload)
        with session_factory() as session, session.begin():
            store(session, entries)
        summary = RunSummary(source, RunStatus.SUCCESS, items_seen=len(entries),
                             items_updated=len(entries))  # fmt: skip
    except (FetchError, AttackParseError) as exc:
        summary = RunSummary(source, RunStatus.FAILED, error=str(exc)[:500])

    with session_factory() as session:
        session.execute(update(FeedRun).where(FeedRun.id == run_id).values(
            status=summary.status, finished_at=datetime.now(UTC),
            items_seen=summary.items_seen, items_updated=summary.items_updated,
            error=summary.error,
        ))  # fmt: skip
        session.commit()
    logger.info("mitre_attack sync finished: status=%s software=%s%s", summary.status,
                summary.items_seen, f" error={summary.error}" if summary.error else "")  # fmt: skip
    return summary
