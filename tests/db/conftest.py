"""Fixtures for tests that need a real PostgreSQL (JSONB, arrays, constraints).

Set TEST_DATABASE_URL to run them (`make test` does this using the disposable
`db-test` container). Without it they are skipped, unless REQUIRE_DB_TESTS=1
(set in CI), in which case a missing database is an error rather than a silent skip.
"""

import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import Session, sessionmaker

ROOT = Path(__file__).resolve().parents[2]
TABLES = (
    "feed_runs", "threats", "iocs",
    "organisations", "assets", "vendor_aliases", "product_aliases",
)  # fmt: skip


def alembic_config(connection) -> Config:
    config = Config(str(ROOT / "alembic.ini"))
    config.attributes["connection"] = connection
    return config


@pytest.fixture(scope="session")
def db_engine() -> Iterator[Engine]:
    """Migrate a fresh test database to head once per test session."""
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        if os.environ.get("REQUIRE_DB_TESTS") == "1":
            pytest.fail("REQUIRE_DB_TESTS=1 but TEST_DATABASE_URL is not set")
        pytest.skip("TEST_DATABASE_URL not set (run `make test` to use the test database)")
    engine = create_engine(url)
    with engine.begin() as connection:
        command.downgrade(alembic_config(connection), "base")
        command.upgrade(alembic_config(connection), "head")
    yield engine
    engine.dispose()


@pytest.fixture
def session_factory(db_engine: Engine) -> Iterator[sessionmaker[Session]]:
    """A session factory on the test database; every table is emptied after each test."""
    yield sessionmaker(bind=db_engine, expire_on_commit=False)
    with db_engine.begin() as connection:
        connection.execute(text(f"TRUNCATE {', '.join(TABLES)} RESTART IDENTITY CASCADE"))
