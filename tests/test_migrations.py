"""Tests that the Alembic set-up is valid, using offline (SQL-only) mode: no database."""

from importlib import import_module
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory

from app.models import (
    AlertKind,
    AlertStatus,
    AssetCategory,
    FeedSource,
    MatchMethod,
    MatchStatus,
    Role,
)

ROOT = Path(__file__).resolve().parent.parent


def alembic_config() -> Config:
    return Config(str(ROOT / "alembic.ini"))


def test_single_head() -> None:
    """Exactly one latest revision, so `alembic upgrade head` is unambiguous."""
    assert ScriptDirectory.from_config(alembic_config()).get_heads() == ["0006"]


def test_upgrade_generates_sql_offline(capsys: pytest.CaptureFixture[str]) -> None:
    command.upgrade(alembic_config(), "head", sql=True)
    sql = capsys.readouterr().out
    assert "CREATE TABLE alembic_version" in sql
    assert "INSERT INTO alembic_version (version_num) VALUES ('0001')" in sql
    for table in (
        "feed_runs", "threats", "iocs",
        "organisations", "assets", "vendor_aliases", "product_aliases", "matches",
        "alerts", "alert_items", "users", "user_sessions", "login_attempts",
        "attack_software", "attack_software_techniques",
    ):  # fmt: skip
        assert f"CREATE TABLE {table}" in sql
    assert "UNIQUE NULLS NOT DISTINCT (organisation_id, vendor, product, version)" in sql
    assert "UNIQUE (asset_id, threat_id)" in sql
    assert "SET version_num='0006'" in sql


def test_migration_categories_match_the_model() -> None:
    """Migrations are frozen copies, so check the CHECK constraint lists every category."""
    migration = import_module("migrations.versions.20261129_0003_inventory")
    assert tuple(c.value for c in AssetCategory) == migration.CATEGORIES


def test_migration_match_enums_match_the_model() -> None:
    migration = import_module("migrations.versions.20261129_0004_matches")
    assert tuple(m.value for m in MatchMethod) == migration.METHODS
    assert tuple(s.value for s in MatchStatus) == migration.STATUSES


def test_migration_alert_enums_match_the_model() -> None:
    migration = import_module("migrations.versions.20261130_0005_alerts")
    assert tuple(k.value for k in AlertKind) == migration.KINDS
    assert tuple(s.value for s in AlertStatus) == migration.STATUSES


def test_migration_dashboard_enums_match_the_model() -> None:
    migration = import_module("migrations.versions.20261130_0006_dashboard")
    assert tuple(r.value for r in Role) == migration.ROLES
    assert tuple(s.value for s in FeedSource) == migration.SOURCES
