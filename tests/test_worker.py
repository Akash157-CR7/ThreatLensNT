"""Tests for the scheduler set-up in app.worker (the scheduler is never started)."""

import logging
import signal
from datetime import timedelta

import pytest
from apscheduler.schedulers.background import BackgroundScheduler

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


def test_each_collector_has_its_own_job(settings: Settings) -> None:
    scheduler = worker.build_scheduler(settings)
    jobs = {job.id: job for job in scheduler.get_jobs()}
    assert {"collect_kev", "collect_asd", "collect_threatfox"} <= set(jobs)
    assert jobs["collect_kev"].trigger.interval == timedelta(hours=6)
    assert jobs["collect_asd"].trigger.interval == timedelta(hours=2)
    assert jobs["collect_kev"].trigger.jitter == worker.JITTER_SECONDS
    assert jobs["collect_kev"].max_instances == 1
    assert jobs["collect_kev"].args == ("kev",)


def test_startup_runs_are_staggered(settings: Settings) -> None:
    jobs = {job.id: job for job in worker.build_scheduler(settings).get_jobs()}
    first = [jobs[f"collect_{n}"].next_run_time for n in ("kev", "asd", "threatfox")]
    assert first == sorted(first)
    assert len(set(first)) == 3


def test_disabling_startup_runs_does_not_pause_jobs(monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression guard: APScheduler 3 treats next_run_time=None as 'paused'."""
    monkeypatch.setenv("COLLECT_ON_STARTUP", "false")
    # A BackgroundScheduler has the same job logic but doesn't block the test.
    monkeypatch.setattr(worker, "BlockingScheduler", BackgroundScheduler)
    scheduler = worker.build_scheduler(Settings())  # type: ignore[call-arg]
    scheduler.start(paused=True)  # computes next run times without running anything
    try:
        job = scheduler.get_job("collect_kev")
        assert job.next_run_time is not None
    finally:
        scheduler.shutdown(wait=False)


def test_collect_job_runs_named_collector(monkeypatch: pytest.MonkeyPatch) -> None:
    ran: list[str] = []
    monkeypatch.setattr(worker, "run_collector", lambda c, _f: ran.append(c.source.value))
    worker.collect_job("asd")
    assert ran == ["asd_acsc"]
