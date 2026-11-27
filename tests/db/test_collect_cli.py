"""The `python -m app.collect` command, end to end against the test database."""

import httpx2
import pytest
from sqlalchemy.orm import Session, sessionmaker

from app import collect
from app.collectors.base import RunSummary
from app.models import RunStatus
from tests.helpers import fixture_bytes, mock_client, serve

ROUTES = {
    "/sites/default/files/feeds/known_exploited_vulnerabilities.json": fixture_bytes(
        "cisa_kev/catalog_sample.json"
    ),
    "/rss/alerts": fixture_bytes("asd_acsc/alerts_sample.xml"),
    "/rss/advisories": fixture_bytes("asd_acsc/advisories_sample.xml"),
}


@pytest.fixture
def offline(monkeypatch: pytest.MonkeyPatch, session_factory: sessionmaker[Session]) -> None:
    """Point the CLI at the test database and at fixture-serving HTTP."""
    monkeypatch.setattr(collect, "get_session_factory", lambda: session_factory)
    monkeypatch.setattr(collect, "build_client", lambda s: mock_client(s, serve(ROUTES)))


@pytest.mark.usefixtures("offline")
def test_all_runs_every_collector(capsys: pytest.CaptureFixture[str]) -> None:
    assert collect.main(["all"]) == 0  # ThreatFox is skipped (no key), which is not a failure
    out = capsys.readouterr().out
    assert "cisa_kev   success" in out
    assert "asd_acsc   success" in out
    assert "threatfox  skipped" in out
    assert "auth.abuse.ch" in out


@pytest.mark.usefixtures("offline")
def test_named_sources_are_deduplicated(capsys: pytest.CaptureFixture[str]) -> None:
    assert collect.main(["kev", "kev"]) == 0
    assert capsys.readouterr().out.count("cisa_kev") == 1


def test_exit_code_is_1_when_a_collector_fails(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    failed = RunSummary("cisa_kev", RunStatus.FAILED, error="HTTP 503")
    monkeypatch.setattr(collect, "run_named", lambda names, settings: [failed])
    assert collect.main(["kev"]) == 1
    assert "note: HTTP 503" in capsys.readouterr().out


def test_unknown_source_is_rejected() -> None:
    with pytest.raises(SystemExit) as excinfo:
        collect.main(["nvd"])
    assert excinfo.value.code == 2


def test_offline_helper_never_reaches_network() -> None:
    handler = serve({})
    assert handler(httpx2.Request("GET", "https://example.org/x")).status_code == 404
