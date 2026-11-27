"""The collection pipeline against real Postgres: idempotency, statuses, isolation."""

from datetime import UTC, datetime
from typing import Any

import httpx2
import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app.collectors import base
from app.collectors.asd_acsc import AsdAcscCollector
from app.collectors.base import Collector, CollectorError, ParseResult, run_collector
from app.collectors.cisa_kev import CisaKevCollector
from app.collectors.http import FetchError
from app.collectors.threatfox import ThreatFoxCollector
from app.config import Settings
from app.models import FeedRun, FeedSource, Ioc, RunStatus, Threat
from tests.helpers import fixture_bytes, mock_client, serve


def threat_row(external_id: str, title: str = "Example vulnerability") -> dict[str, Any]:
    return {
        "external_id": external_id,
        "threat_type": "vulnerability",
        "title": title,
        "vendor": "Example",
        "product": "Widget",
        "description": "Something bad.",
        "required_action": "Update it.",
        "severity": None,
        "ransomware_flag": False,
        "cve_ids": [external_id],
        "reference_url": None,
        "published_at": datetime(2026, 11, 1, tzinfo=UTC),
        "due_date": None,
        "raw": {"id": external_id, "title": title},
    }


class FakeCollector(Collector):
    """Returns whatever result (or raises whatever error) a test gives it."""

    source = FeedSource.CISA_KEV
    model = Threat

    def __init__(
        self,
        result: ParseResult | None = None,
        error: Exception | None = None,
        skip: str | None = None,
    ) -> None:
        self.result = result or ParseResult()
        self.error = error
        self.skip = skip
        self.calls = 0

    def skip_reason(self) -> str | None:
        return self.skip

    def collect(self) -> ParseResult:
        self.calls += 1
        if self.error:
            raise self.error
        # Fresh copies, so a second run isn't affected by in-place changes.
        return ParseResult(rows=[dict(r) for r in self.result.rows], invalid=self.result.invalid)


def count(session_factory: sessionmaker[Session], model: type) -> int:
    with session_factory() as session:
        return session.scalar(select(func.count()).select_from(model)) or 0


def latest_run(session_factory: sessionmaker[Session]) -> FeedRun:
    with session_factory() as session:
        run = session.scalars(select(FeedRun).order_by(FeedRun.id.desc())).first()
        assert run is not None
        return run


def test_first_run_inserts_and_records_success(session_factory: sessionmaker[Session]) -> None:
    rows = [threat_row("CVE-2026-0001"), threat_row("CVE-2026-0002")]
    summary = run_collector(FakeCollector(ParseResult(rows=rows)), session_factory)

    assert summary.status is RunStatus.SUCCESS
    assert (summary.items_seen, summary.items_new, summary.items_updated) == (2, 2, 0)
    assert count(session_factory, Threat) == 2
    run = latest_run(session_factory)
    assert run.status == "success"
    assert run.finished_at is not None and run.finished_at >= run.started_at
    assert run.error is None


def test_second_identical_run_changes_nothing(session_factory: sessionmaker[Session]) -> None:
    collector = FakeCollector(ParseResult(rows=[threat_row("CVE-2026-0001")]))
    run_collector(collector, session_factory)
    with session_factory() as session:
        before = session.scalars(select(Threat)).one().updated_at

    summary = run_collector(collector, session_factory)

    assert (summary.items_new, summary.items_updated) == (0, 0)
    assert count(session_factory, Threat) == 1
    assert count(session_factory, FeedRun) == 2
    with session_factory() as session:
        assert session.scalars(select(Threat)).one().updated_at == before


def test_changed_record_is_updated_in_place(session_factory: sessionmaker[Session]) -> None:
    run_collector(FakeCollector(ParseResult(rows=[threat_row("CVE-2026-0001")])), session_factory)
    with session_factory() as session:
        original = session.scalars(select(Threat)).one()

    changed = FakeCollector(ParseResult(rows=[threat_row("CVE-2026-0001", title="Now worse")]))
    clock = lambda: datetime(2030, 1, 1, tzinfo=UTC)  # noqa: E731
    summary = run_collector(changed, session_factory, clock=clock)

    assert (summary.items_new, summary.items_updated) == (0, 1)
    with session_factory() as session:
        updated = session.scalars(select(Threat)).one()
    assert updated.title == "Now worse"
    assert updated.id == original.id
    assert updated.first_seen_at == original.first_seen_at
    assert updated.updated_at == datetime(2030, 1, 1, tzinfo=UTC)


def test_invalid_records_make_run_partial(session_factory: sessionmaker[Session]) -> None:
    summary = run_collector(
        FakeCollector(ParseResult(rows=[threat_row("CVE-2026-0001")], invalid=2)), session_factory
    )
    assert summary.status is RunStatus.PARTIAL
    assert summary.items_seen == 3
    assert latest_run(session_factory).error == "2 invalid records skipped"
    assert count(session_factory, Threat) == 1


def test_all_invalid_is_a_failure(session_factory: sessionmaker[Session]) -> None:
    summary = run_collector(FakeCollector(ParseResult(invalid=5)), session_factory)
    assert summary.status is RunStatus.FAILED
    assert summary.error == "all 5 records failed validation"


def test_empty_feed_is_success(session_factory: sessionmaker[Session]) -> None:
    assert run_collector(FakeCollector(), session_factory).status is RunStatus.SUCCESS


def test_fetch_failure_is_recorded_not_raised(session_factory: sessionmaker[Session]) -> None:
    summary = run_collector(FakeCollector(error=FetchError("HTTP 503")), session_factory)
    assert summary.status is RunStatus.FAILED
    run = latest_run(session_factory)
    assert (run.status, run.error) == ("failed", "HTTP 503")
    assert count(session_factory, Threat) == 0


def test_unexpected_error_details_are_not_stored(session_factory: sessionmaker[Session]) -> None:
    run_collector(FakeCollector(error=RuntimeError("secret detail")), session_factory)
    assert latest_run(session_factory).error == "unexpected error: RuntimeError"


def test_skipped_collector_never_fetches(session_factory: sessionmaker[Session]) -> None:
    collector = FakeCollector(skip="not configured")
    summary = run_collector(collector, session_factory)
    assert summary.status is RunStatus.SKIPPED
    assert collector.calls == 0
    assert latest_run(session_factory).error == "not configured"


def test_database_error_rolls_back_whole_batch(session_factory: sessionmaker[Session]) -> None:
    """One row breaks a DB rule: nothing from that run is stored (all or nothing)."""
    bad = threat_row("CVE-2026-0002") | {"threat_type": "not-a-type"}
    collector = FakeCollector(ParseResult(rows=[threat_row("CVE-2026-0001"), bad]))
    summary = run_collector(collector, session_factory)
    assert summary.status is RunStatus.FAILED
    assert summary.error == "unexpected error: IntegrityError"
    assert count(session_factory, Threat) == 0


def test_duplicates_within_one_feed_are_merged(session_factory: sessionmaker[Session]) -> None:
    rows = [threat_row("CVE-2026-0001", "old"), threat_row("CVE-2026-0001", "new")]
    summary = run_collector(FakeCollector(ParseResult(rows=rows)), session_factory)
    assert summary.items_new == 1
    with session_factory() as session:
        assert session.scalars(select(Threat.title)).one() == "new"


def test_lookups_work_across_batches(
    session_factory: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(base, "LOOKUP_BATCH_SIZE", 2)
    rows = [threat_row(f"CVE-2026-{n:04d}") for n in range(1, 6)]
    collector = FakeCollector(ParseResult(rows=rows))
    run_collector(collector, session_factory)
    assert run_collector(collector, session_factory).items_new == 0


# ---------------------------------------------------------------- real collectors, fixture data


def test_kev_end_to_end(settings: Settings, session_factory: sessionmaker[Session]) -> None:
    client = mock_client(settings, lambda r: httpx2.Response(200, content=fixture_bytes(
        "cisa_kev/catalog_sample.json")))  # fmt: skip
    collector = CisaKevCollector(settings, client)
    assert run_collector(collector, session_factory).items_new == 4
    assert run_collector(collector, session_factory).items_new == 0  # idempotent
    with session_factory() as session:
        fortinet = session.scalars(
            select(Threat).where(Threat.external_id == "CVE-2019-6693")
        ).one()
    assert fortinet.ransomware_flag is True
    assert fortinet.raw["vendorProject"] == "Fortinet"


def test_asd_end_to_end(settings: Settings, session_factory: sessionmaker[Session]) -> None:
    handler = serve({
        "/rss/alerts": fixture_bytes("asd_acsc/alerts_sample.xml"),
        "/rss/advisories": fixture_bytes("asd_acsc/advisories_sample.xml"),
    })  # fmt: skip
    summary = run_collector(
        AsdAcscCollector(settings, mock_client(settings, handler)), session_factory
    )
    assert (summary.status, summary.items_new) == (RunStatus.SUCCESS, 5)
    assert latest_run(session_factory).source == "asd_acsc"


def test_threatfox_end_to_end(
    monkeypatch: pytest.MonkeyPatch, session_factory: sessionmaker[Session]
) -> None:
    monkeypatch.setenv("THREATFOX_AUTH_KEY", "test-key")
    settings = Settings()  # type: ignore[call-arg]
    client = mock_client(settings, lambda r: httpx2.Response(200, content=fixture_bytes(
        "threatfox/get_iocs_sample.json")))  # fmt: skip
    summary = run_collector(ThreatFoxCollector(settings, client), session_factory)
    assert (summary.status, summary.items_new, summary.items_invalid) == (RunStatus.PARTIAL, 3, 1)
    assert count(session_factory, Ioc) == 3
    assert count(session_factory, Threat) == 0  # IOCs never land in threats


def test_one_failing_feed_does_not_affect_another(
    settings: Settings, session_factory: sessionmaker[Session]
) -> None:
    broken = mock_client(settings, lambda r: httpx2.Response(500))
    working = mock_client(settings, lambda r: httpx2.Response(200, content=fixture_bytes(
        "cisa_kev/catalog_sample.json")))  # fmt: skip
    monkeypatch_policy = Settings(http_max_attempts=1)  # type: ignore[call-arg]
    failed = run_collector(AsdAcscCollector(monkeypatch_policy, broken), session_factory)
    succeeded = run_collector(CisaKevCollector(settings, working), session_factory)
    assert failed.status is RunStatus.FAILED
    assert succeeded.status is RunStatus.SUCCESS


def test_collector_error_message_stored(session_factory: sessionmaker[Session]) -> None:
    run_collector(FakeCollector(error=CollectorError("ASD alert feed is not RSS")), session_factory)
    assert latest_run(session_factory).error == "ASD alert feed is not RSS"
