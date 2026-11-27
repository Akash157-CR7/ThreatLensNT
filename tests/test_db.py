"""Tests for app.db helpers, using in-memory SQLite (no network, no Postgres)."""

import logging

import pytest
from sqlalchemy import create_engine

from app.db import check_database, get_engine, get_session


def test_check_database_true_when_reachable() -> None:
    assert check_database(create_engine("sqlite://")) is True


def test_check_database_false_and_logged_when_unreachable(
    caplog: pytest.LogCaptureFixture, tmp_path
) -> None:
    broken = create_engine(f"sqlite:///{tmp_path}/missing-dir/db.sqlite")
    with caplog.at_level(logging.WARNING, logger="app.db"):
        assert check_database(broken) is False
    assert "Database check failed: OperationalError" in caplog.text


def test_engine_is_created_once_with_app_role() -> None:
    engine = get_engine()
    assert engine is get_engine()
    assert engine.url.username == "threatlens_app"


def test_get_session_yields_and_closes_a_session() -> None:
    sessions = get_session()
    session = next(sessions)
    assert session.bind is get_engine()
    with pytest.raises(StopIteration):
        next(sessions)
