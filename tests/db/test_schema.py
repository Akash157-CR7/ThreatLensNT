"""Migrations against real Postgres: they apply, reverse, match the models, and enforce rules."""

from datetime import UTC, datetime

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import Engine, inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.models import Base, FeedRun, Threat
from tests.db.conftest import alembic_config


def test_head_creates_all_tables(db_engine: Engine) -> None:
    tables = set(inspect(db_engine).get_table_names())
    assert {"feed_runs", "threats", "iocs", "alembic_version"} <= tables


def test_models_match_migrations(db_engine: Engine) -> None:
    """If a model changes without a migration, this fails (schema drift)."""
    with db_engine.connect() as connection:
        assert compare_metadata(MigrationContext.configure(connection), Base.metadata) == []


def test_downgrade_and_upgrade_round_trip(db_engine: Engine) -> None:
    with db_engine.begin() as connection:
        command.downgrade(alembic_config(connection), "0001")
    assert "threats" not in inspect(db_engine).get_table_names()
    with db_engine.begin() as connection:
        command.upgrade(alembic_config(connection), "head")
    assert "threats" in inspect(db_engine).get_table_names()


def test_status_check_constraint(session_factory: sessionmaker[Session]) -> None:
    with session_factory() as session:
        session.add(FeedRun(source="cisa_kev", status="exploded", started_at=datetime.now(UTC)))
        with pytest.raises(IntegrityError):
            session.commit()


def test_source_and_external_id_are_unique(session_factory: sessionmaker[Session]) -> None:
    def threat() -> Threat:
        return Threat(
            source="cisa_kev", external_id="CVE-2026-0001", threat_type="vulnerability",
            title="t", description="d", raw={}, content_hash="h", cve_ids=[],
        )  # fmt: skip

    with session_factory() as session:
        session.add(threat())
        session.commit()
        session.add(threat())
        with pytest.raises(IntegrityError):
            session.commit()
