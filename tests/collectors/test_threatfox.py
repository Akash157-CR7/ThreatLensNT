"""Tests for the ThreatFox collector, using synthetic fixtures (no real ThreatFox data)."""

import json
from datetime import UTC, datetime

import httpx2
import pytest

from app.collectors.base import CollectorError, describe_error
from app.collectors.http import FetchError
from app.collectors.threatfox import ThreatFoxCollector, parse_response, parse_threatfox_time
from app.config import Settings
from tests.helpers import fixture_bytes, mock_client

SAMPLE = "threatfox/get_iocs_sample.json"
KEY = "test-threatfox-key-123"  # gitleaks:allow - fake key used only in tests


def test_parses_valid_iocs_and_counts_invalid() -> None:
    result = parse_response(fixture_bytes(SAMPLE))
    assert [row["external_id"] for row in result.rows] == ["1000001", "1000002", "1000003"]
    assert result.invalid == 1  # confidence_level 150 is out of range


def test_maps_fields_onto_ioc_columns() -> None:
    first = parse_response(fixture_bytes(SAMPLE)).rows[0]
    assert first["ioc"] == "c2.malicious.example.net"
    assert first["ioc_type"] == "domain"
    assert first["malware_printable"] == "Cobalt Strike"
    assert first["malware_aliases"] == ["Agentemis", "BEACON", "CobaltStrike"]
    assert first["confidence_level"] == 100
    assert first["first_seen_at"] == datetime(2026, 11, 27, 13, 36, 27, tzinfo=UTC)
    assert first["last_seen_at"] is None
    assert first["reference_url"] == "https://reports.example.org/cobalt-strike-c2"
    assert first["tags"] == ["CobaltStrike", "c2"]


def test_numeric_id_null_alias_and_null_tags() -> None:
    second = parse_response(fixture_bytes(SAMPLE)).rows[1]
    assert second["external_id"] == "1000002"
    assert second["malware_aliases"] == []
    assert second["tags"] == []
    assert second["last_seen_at"] == datetime(2026, 11, 27, 20, 15, 42, tzinfo=UTC)


def test_dangerous_reference_url_is_dropped() -> None:
    second = parse_response(fixture_bytes(SAMPLE)).rows[1]
    assert second["raw"]["reference"] == "javascript:alert(1)"
    assert second["reference_url"] is None


def test_no_result_is_empty_not_an_error() -> None:
    result = parse_response(fixture_bytes("threatfox/no_result.json"))
    assert result.rows == []
    assert result.invalid == 0


def test_error_status_raises_with_status_only() -> None:
    with pytest.raises(CollectorError, match="unknown_auth_key"):
        parse_response(fixture_bytes("threatfox/bad_auth.json"))


def test_ok_without_list_raises() -> None:
    with pytest.raises(CollectorError, match="no IOC list"):
        parse_response(json.dumps({"query_status": "ok", "data": "oops"}).encode())


def test_non_json_raises() -> None:
    with pytest.raises(CollectorError, match="not valid JSON"):
        parse_response(b"\xff\xfe")


def test_timestamp_parsing() -> None:
    assert parse_threatfox_time("2026-01-02 03:04:05 UTC") == datetime(
        2026, 1, 2, 3, 4, 5, tzinfo=UTC
    )
    assert parse_threatfox_time(None) is None
    assert parse_threatfox_time("") is None
    already = datetime(2026, 1, 1, tzinfo=UTC)
    assert parse_threatfox_time(already) is already
    with pytest.raises(ValueError):
        parse_threatfox_time("yesterday")


def test_skipped_without_key(settings: Settings) -> None:
    collector = ThreatFoxCollector(settings, mock_client(settings, lambda r: httpx2.Response(500)))
    assert "auth.abuse.ch" in (collector.skip_reason() or "")
    assert collector.secret_values() == []


@pytest.mark.parametrize("value", ["", "   ", "change-me-threatfox"])
def test_empty_or_placeholder_key_counts_as_missing(
    monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.setenv("THREATFOX_AUTH_KEY", value)
    assert Settings().threatfox_key_configured() is False  # type: ignore[call-arg]


def test_collect_posts_query_with_auth_header(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("THREATFOX_AUTH_KEY", KEY)
    settings = Settings()  # type: ignore[call-arg]
    seen: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        seen.append(request)
        return httpx2.Response(200, content=fixture_bytes(SAMPLE))

    collector = ThreatFoxCollector(settings, mock_client(settings, handler))
    assert collector.skip_reason() is None
    result = collector.collect()

    assert len(result.rows) == 3
    request = seen[0]
    assert request.method == "POST"
    assert request.headers["Auth-Key"] == KEY
    assert KEY not in str(request.url)  # key travels in a header, never the URL
    assert json.loads(request.content) == {"query": "get_iocs", "days": 1}


def test_key_is_redacted_from_stored_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("THREATFOX_AUTH_KEY", KEY)
    settings = Settings()  # type: ignore[call-arg]
    collector = ThreatFoxCollector(settings, mock_client(settings, lambda r: httpx2.Response(500)))
    message = describe_error(FetchError(f"failed with {KEY}"), collector.secret_values())
    assert KEY not in message
    assert "[redacted]" in message


@pytest.mark.parametrize("status", [401, 403])
def test_rejected_key_gives_clear_message(monkeypatch: pytest.MonkeyPatch, status: int) -> None:
    """ThreatFox answers a bad key with HTTP 401 and {"error": "Unauthorized"}."""
    monkeypatch.setenv("THREATFOX_AUTH_KEY", KEY)
    settings = Settings()  # type: ignore[call-arg]
    client = mock_client(
        settings, lambda r: httpx2.Response(status, json={"error": "Unauthorized"})
    )
    with pytest.raises(CollectorError, match=f"rejected the Auth-Key \\(HTTP {status}\\)"):
        ThreatFoxCollector(settings, client).collect()


def test_other_fetch_errors_pass_through(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("THREATFOX_AUTH_KEY", KEY)
    settings = Settings(http_max_attempts=1)  # type: ignore[call-arg]
    client = mock_client(settings, lambda r: httpx2.Response(502))
    with pytest.raises(FetchError, match="HTTP 502"):
        ThreatFoxCollector(settings, client).collect()
