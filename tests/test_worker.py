"""Tests for the scheduler set-up in app.worker (the scheduler is never started)."""

import logging
import signal
from datetime import timedelta

import pytest

from app import worker
from app.config import Settings


def test_scheduler_has_heartbeat_job(settings: Settings) -> None:
    scheduler = worker.build_scheduler(settings)
    job = scheduler.get_job("heartbeat")
    assert job is not None
    assert job.trigger.interval == timedelta(minutes=5)
    assert job.max_instances == 1
    assert job.coalesce is True
    assert str(scheduler.timezone) == "Australia/Darwin"


def test_heartbeat_interval_comes_from_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WORKER_HEARTBEAT_MINUTES", "30")
    scheduler = worker.build_scheduler(Settings())  # type: ignore[call-arg]
    assert scheduler.get_job("heartbeat").trigger.interval == timedelta(minutes=30)


@pytest.mark.parametrize(("db_ok", "expected"), [(True, "ok"), (False, "unavailable")])
def test_heartbeat_logs_database_state(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, db_ok: bool, expected: str
) -> None:
    monkeypatch.setattr(worker, "check_database", lambda _engine: db_ok)
    with caplog.at_level(logging.INFO, logger="app.worker"):
        worker.heartbeat()
    assert f"database={expected}" in caplog.text


def test_main_starts_scheduler_and_stops_on_sigterm(monkeypatch: pytest.MonkeyPatch) -> None:
    """main() registers signal handlers; SIGTERM should shut the scheduler down."""
    handlers: dict[int, object] = {}
    monkeypatch.setattr(signal, "signal", lambda sig, handler: handlers.__setitem__(sig, handler))

    started = []

    class FakeScheduler:
        def get_jobs(self) -> list:
            return []

        def start(self) -> None:
            started.append(True)

        def shutdown(self, wait: bool) -> None:
            started.append(("shutdown", wait))

    monkeypatch.setattr(worker, "build_scheduler", lambda _settings: FakeScheduler())
    worker.main()

    assert started == [True]
    handlers[signal.SIGTERM](signal.SIGTERM, None)  # type: ignore[operator]
    assert started[-1] == ("shutdown", False)
    assert signal.SIGINT in handlers
