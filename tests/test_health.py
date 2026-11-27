"""Tests for the FastAPI app factory and health endpoints."""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine

from app import health
from app.config import Settings
from app.health import database_is_ready
from app.main import create_app


def client_with_db(settings: Settings, db_ok: bool) -> TestClient:
    """Build a test client whose database check returns a fixed answer."""
    app = create_app(settings)
    app.dependency_overrides[database_is_ready] = lambda: db_ok
    return TestClient(app)


def test_liveness_is_ok_without_database(settings: Settings) -> None:
    response = client_with_db(settings, db_ok=False).get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_readiness_ok_when_database_up(settings: Settings) -> None:
    response = client_with_db(settings, db_ok=True).get("/health/ready")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "checks": {"database": "ok"}}


def test_readiness_503_when_database_down(settings: Settings) -> None:
    response = client_with_db(settings, db_ok=False).get("/health/ready")
    assert response.status_code == 503
    assert response.json()["checks"]["database"] == "unavailable"


def test_readiness_with_real_check_and_broken_db(
    settings: Settings, monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    """Uses the real check against a SQLite file that can't be opened (no network)."""
    broken = create_engine(f"sqlite:///{tmp_path}/missing-dir/secret-name.sqlite")
    monkeypatch.setattr(health, "get_engine", lambda: broken)
    response = TestClient(create_app(settings)).get("/health/ready")
    assert response.status_code == 503
    assert "secret-name" not in response.text  # no connection details leaked


@pytest.mark.parametrize(
    ("environment", "docs_status"),
    [("development", 200), ("test", 404), ("production", 404)],
)
def test_api_docs_only_in_development(
    monkeypatch: pytest.MonkeyPatch, environment: str, docs_status: int
) -> None:
    monkeypatch.setenv("ENVIRONMENT", environment)
    client = TestClient(create_app(Settings()))  # type: ignore[call-arg]
    assert client.get("/docs").status_code == docs_status
    assert client.get("/openapi.json").status_code == docs_status


def test_create_app_uses_cached_settings_by_default() -> None:
    app = create_app()
    assert app.title == "ThreatLens NT"
    assert app.debug is False
