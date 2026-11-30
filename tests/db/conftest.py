"""Fixtures for tests that need a real PostgreSQL (JSONB, arrays, constraints).

Set TEST_DATABASE_URL to run them (`make test` does this using the disposable
`db-test` container). Without it they are skipped, unless REQUIRE_DB_TESTS=1
(set in CI), in which case a missing database is an error rather than a silent skip.
"""

import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.inventory import ALIAS_FILE, DEMO_FILE
from app.inventory.schemas import AliasFile, InventoryFile, read_toml
from app.inventory.store import import_inventory, replace_aliases
from app.models import Role, Threat
from tests.db.web import VIEWER, add_user, client_for, sign_in

ROOT = Path(__file__).resolve().parents[2]
TABLES = (
    "feed_runs", "threats", "iocs",
    "organisations", "assets", "vendor_aliases", "product_aliases", "matches",
    "alerts", "alert_items", "users", "user_sessions", "login_attempts",
    "attack_software", "attack_software_techniques",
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


def add_threat(
    session: Session,
    external_id: str,
    vendor: str | None,
    product: str | None,
    *,
    ransomware: bool = False,
    days_ago: int = 10,
    source: str = "cisa_kev",
    description: str = "A flaw.",
) -> int:
    """Insert a minimal threat row and return its id."""
    threat = Threat(
        source=source, external_id=external_id,
        threat_type="vulnerability" if source == "cisa_kev" else "alert",
        title=f"{vendor} {product}", vendor=vendor, product=product, description=description,
        ransomware_flag=ransomware, cve_ids=[], raw={}, content_hash="h",
        published_at=datetime.now(UTC) - timedelta(days=days_ago),
    )  # fmt: skip
    session.add(threat)
    session.flush()
    return threat.id


@pytest.fixture
def matching_db(session_factory: sessionmaker[Session]) -> sessionmaker[Session]:
    """The test database with aliases, the three demo businesses and four threats.

    Expected matches: Office (ransomware) hits all three businesses, FortiOS hits
    Top End Ledger, "Worry-Free ... Agents" is a fuzzy needs-review for Red Centre,
    and the ASD item matches nobody.
    """
    with session_factory() as session:
        replace_aliases(session, read_toml(ALIAS_FILE, AliasFile))
        import_inventory(session, read_toml(DEMO_FILE, InventoryFile))
        add_threat(session, "CVE-2026-0001", "Microsoft", "Office", ransomware=True)
        add_threat(session, "CVE-2026-0002", "Fortinet", "FortiOS", days_ago=400)
        add_threat(session, "CVE-2026-0003", "Trend Micro", "Worry-Free Business Security Agents")
        add_threat(session, "https://www.cyber.gov.au/x", None, None, source="asd_acsc",
                   description="Advice on backups for small business.")  # fmt: skip
        session.commit()
    return session_factory


@pytest.fixture
def web(matching_db: sessionmaker[Session], settings: Settings) -> TestClient:
    """A client on the test database (demo businesses + four threats), not signed in."""
    return client_for(matching_db, settings)


@pytest.fixture
def admin(web: TestClient, matching_db: sessionmaker[Session]) -> TestClient:
    add_user(matching_db)
    assert sign_in(web).status_code == 303
    return web


@pytest.fixture
def viewer(web: TestClient, matching_db: sessionmaker[Session]) -> TestClient:
    add_user(matching_db, VIEWER, Role.VIEWER)
    assert sign_in(web, VIEWER).status_code == 303
    return web
