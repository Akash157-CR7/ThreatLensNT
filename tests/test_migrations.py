"""Tests that the Alembic set-up is valid, using offline (SQL-only) mode: no database."""

from importlib import import_module
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory

from app.models import AssetCategory

ROOT = Path(__file__).resolve().parent.parent


def alembic_config() -> Config:
    return Config(str(ROOT / "alembic.ini"))


def test_single_head() -> None:
    """Exactly one latest revision, so `alembic upgrade head` is unambiguous."""
    assert ScriptDirectory.from_config(alembic_config()).get_heads() == ["0003"]


def test_upgrade_generates_sql_offline(capsys: pytest.CaptureFixture[str]) -> None:
    command.upgrade(alembic_config(), "head", sql=True)
    sql = capsys.readouterr().out
    assert "CREATE TABLE alembic_version" in sql
    assert "INSERT INTO alembic_version (version_num) VALUES ('0001')" in sql
    for table in (
        "feed_runs", "threats", "iocs",
        "organisations", "assets", "vendor_aliases", "product_aliases",
    ):  # fmt: skip
        assert f"CREATE TABLE {table}" in sql
    assert "UNIQUE NULLS NOT DISTINCT (organisation_id, vendor, product, version)" in sql
    assert "SET version_num='0003'" in sql


def test_migration_categories_match_the_model() -> None:
    """Migrations are frozen copies, so check the CHECK constraint lists every category."""
    migration = import_module("migrations.versions.20261129_0003_inventory")
    assert tuple(c.value for c in AssetCategory) == migration.CATEGORIES
