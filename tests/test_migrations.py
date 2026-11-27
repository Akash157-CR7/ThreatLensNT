"""Tests that the Alembic set-up is valid, using offline (SQL-only) mode: no database."""

from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory

ROOT = Path(__file__).resolve().parent.parent


def alembic_config() -> Config:
    return Config(str(ROOT / "alembic.ini"))


def test_single_head() -> None:
    """Exactly one latest revision, so `alembic upgrade head` is unambiguous."""
    assert ScriptDirectory.from_config(alembic_config()).get_heads() == ["0002"]


def test_upgrade_generates_sql_offline(capsys: pytest.CaptureFixture[str]) -> None:
    command.upgrade(alembic_config(), "head", sql=True)
    sql = capsys.readouterr().out
    assert "CREATE TABLE alembic_version" in sql
    assert "INSERT INTO alembic_version (version_num) VALUES ('0001')" in sql
    for table in ("feed_runs", "threats", "iocs"):
        assert f"CREATE TABLE {table}" in sql
    assert "SET version_num='0002'" in sql
