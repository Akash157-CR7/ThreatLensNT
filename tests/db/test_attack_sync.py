"""ATT&CK sync against the test database, with a fake HTTP server (no network)."""

from datetime import UTC, datetime, timedelta

import httpx2
import pytest
from sqlalchemy import select, update
from sqlalchemy.orm import Session, sessionmaker

from app import worker
from app.attack.lookup import techniques_for
from app.attack.sync import sync_attack, sync_is_due
from app.config import Settings
from app.models import AttackSoftware, AttackSoftwareTechnique, FeedRun
from tests.helpers import fixture_bytes, mock_client

SAMPLE = fixture_bytes("mitre_attack/enterprise_sample.json")


def sync(settings: Settings, factory: sessionmaker[Session], status: int = 200, body=SAMPLE):
    client = mock_client(settings, lambda _r: httpx2.Response(status, content=body))
    return sync_attack(settings, client, factory)


def test_sync_stores_software_and_records_the_run(
    settings: Settings, session_factory: sessionmaker[Session]
) -> None:
    summary = sync(settings, session_factory)
    assert (summary.status, summary.items_seen) == ("success", 2)
    with session_factory() as db:
        names = db.scalars(select(AttackSoftware.name).order_by(AttackSoftware.attack_id)).all()
        assert names == ["Mimikatz", "Cobalt Strike"]
        run = db.scalar(select(FeedRun.status).where(FeedRun.source == "mitre_attack"))
        assert run == "success"
        found = techniques_for(db, ["Cobalt Strike", "beacon", "Nothing"])
    assert set(found) == {"Cobalt Strike", "beacon"}
    assert [t.technique_id for t in found["beacon"].techniques] == ["T1059.001", "T1071.001"]


def test_second_sync_replaces_the_first(
    settings: Settings, session_factory: sessionmaker[Session]
) -> None:
    sync(settings, session_factory)
    sync(settings, session_factory)
    with session_factory() as db:
        assert len(db.scalars(select(AttackSoftware)).all()) == 2
        assert len(db.scalars(select(AttackSoftwareTechnique)).all()) == 3


@pytest.mark.parametrize(("status", "body", "error"), [
    (500, b"", "HTTP 500"), (200, b"not json", "not valid JSON"),
])  # fmt: skip
def test_failures_keep_the_old_copy(
    settings: Settings, session_factory: sessionmaker[Session], status: int, body: bytes,
    error: str, monkeypatch: pytest.MonkeyPatch,
) -> None:  # fmt: skip
    sync(settings, session_factory)
    monkeypatch.setenv("HTTP_MAX_ATTEMPTS", "1")
    summary = sync(Settings(), session_factory, status, body)  # type: ignore[call-arg]
    assert summary.status == "failed" and error in (summary.error or "")
    with session_factory() as db:
        assert len(db.scalars(select(AttackSoftware)).all()) == 2


def test_sync_is_due_only_when_stale(
    settings: Settings, session_factory: sessionmaker[Session]
) -> None:
    assert sync_is_due(session_factory, settings)
    sync(settings, session_factory)
    assert not sync_is_due(session_factory, settings)
    with session_factory() as db:
        db.execute(update(FeedRun).values(finished_at=datetime.now(UTC) - timedelta(days=8)))
        db.commit()
    assert sync_is_due(session_factory, settings)


def test_lookup_with_no_families(session_factory: sessionmaker[Session]) -> None:
    with session_factory() as db:
        assert techniques_for(db, []) == {}


def test_worker_attack_job_skips_a_fresh_copy(
    monkeypatch: pytest.MonkeyPatch, session_factory: sessionmaker[Session]
) -> None:
    monkeypatch.setattr(worker, "get_session_factory", lambda: session_factory)
    synced: list[bool] = []
    monkeypatch.setattr(worker, "sync_attack", lambda *_args: synced.append(True))
    worker.attack_job()
    assert synced == [True]
    monkeypatch.setattr(worker, "sync_is_due", lambda *_args: False)
    worker.attack_job()
    assert synced == [True]
