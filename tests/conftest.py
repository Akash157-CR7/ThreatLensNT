"""Shared test fixtures. Tests never touch the network or a real database."""

from collections.abc import Iterator

import pytest

from app.config import Settings, get_settings
from app.db import get_engine, get_session_factory

TEST_ENV = {
    "ENVIRONMENT": "test",
    "DB_HOST": "db.invalid",  # .invalid is reserved and can never resolve
    "DB_APP_PASSWORD": "test-app-password",
    "DB_OWNER_PASSWORD": "test-owner-password",
    "ALLOWED_HOSTS": "testserver,127.0.0.1,localhost",  # TestClient sends Host: testserver
    "PWNED_PASSWORDS_CHECK": "false",  # tests never call the network
}


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch: pytest.MonkeyPatch, tmp_path) -> Iterator[None]:
    """Give every test a clean, known environment.

    Runs from an empty temp directory so a developer's real `.env` is never read,
    and clears cached settings/engines before and after each test.
    """
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("THREATFOX_AUTH_KEY", raising=False)
    for key, value in TEST_ENV.items():
        monkeypatch.setenv(key, value)
    for cached in (get_settings, get_engine, get_session_factory):
        cached.cache_clear()
    yield
    for cached in (get_settings, get_engine, get_session_factory):
        cached.cache_clear()


@pytest.fixture
def settings() -> Settings:
    """Settings built from the test environment."""
    return get_settings()
