"""Tests for the CISA KEV collector, using a real (trimmed) catalogue fixture."""

import json
import logging
from datetime import UTC, date, datetime

import httpx2
import pytest
from pydantic import ValidationError

from app.collectors.base import CollectorError
from app.collectors.cisa_kev import CisaKevCollector, parse_catalog
from app.config import Settings
from tests.helpers import fixture_bytes, mock_client

SAMPLE = "cisa_kev/catalog_sample.json"


def sample_document() -> dict:
    return json.loads(fixture_bytes(SAMPLE))


def encode(document: dict) -> bytes:
    return json.dumps(document).encode()


def test_parses_every_sample_entry() -> None:
    result = parse_catalog(fixture_bytes(SAMPLE))
    assert result.invalid == 0
    assert [row["external_id"] for row in result.rows] == [
        "CVE-2026-120705",
        "CVE-2019-6693",
        "CVE-2026-124194",
        "CVE-2026-119977",
    ]


def test_maps_fields_onto_threat_columns() -> None:
    fortinet = parse_catalog(fixture_bytes(SAMPLE)).rows[1]
    assert fortinet["threat_type"] == "vulnerability"
    assert fortinet["vendor"] == "Fortinet"
    assert fortinet["product"] == "FortiOS"
    assert fortinet["ransomware_flag"] is True  # "Known" ransomware campaign use
    assert fortinet["cve_ids"] == ["CVE-2019-6693"]
    assert fortinet["reference_url"] == "https://nvd.nist.gov/vuln/detail/CVE-2019-6693"
    assert isinstance(fortinet["due_date"], date)
    assert fortinet["published_at"].tzinfo == UTC
    assert fortinet["required_action"]
    assert fortinet["raw"]["cveID"] == "CVE-2019-6693"  # original kept


def test_unknown_ransomware_use_is_false() -> None:
    assert parse_catalog(fixture_bytes(SAMPLE)).rows[0]["ransomware_flag"] is False


def test_published_at_is_midnight_utc_of_date_added() -> None:
    row = parse_catalog(fixture_bytes(SAMPLE)).rows[0]
    assert row["published_at"] == datetime(2026, 11, 27, tzinfo=UTC)


def test_invalid_entries_are_skipped_and_counted() -> None:
    document = sample_document()
    document["vulnerabilities"][0]["cveID"] = "not-a-cve"
    del document["vulnerabilities"][1]["requiredAction"]
    result = parse_catalog(encode(document))
    assert result.invalid == 2
    assert len(result.rows) == 2


def test_new_upstream_fields_are_tolerated() -> None:
    document = sample_document()
    document["vulnerabilities"][0]["someFutureField"] = "x"
    result = parse_catalog(encode(document))
    assert result.invalid == 0
    assert result.rows[0]["raw"]["someFutureField"] == "x"


def test_optional_fields_may_be_missing() -> None:
    document = sample_document()
    for key in ["knownRansomwareCampaignUse", "forensicTriage", "notes", "cwes"]:
        del document["vulnerabilities"][0][key]
    result = parse_catalog(encode(document))
    assert result.invalid == 0
    assert result.rows[0]["ransomware_flag"] is False


def test_non_json_payload_raises() -> None:
    with pytest.raises(CollectorError, match="not valid JSON"):
        parse_catalog(b"<html>maintenance</html>")


def test_missing_top_level_field_raises() -> None:
    document = sample_document()
    del document["vulnerabilities"]
    with pytest.raises(ValidationError):
        parse_catalog(encode(document))


def test_count_mismatch_is_logged(caplog: pytest.LogCaptureFixture) -> None:
    document = sample_document()
    document["count"] = 99
    with caplog.at_level(logging.WARNING):
        parse_catalog(encode(document))
    assert "differs" in caplog.text


def test_collect_fetches_configured_url(settings: Settings) -> None:
    seen: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        seen.append(request)
        return httpx2.Response(200, content=fixture_bytes(SAMPLE))

    result = CisaKevCollector(settings, mock_client(settings, handler)).collect()
    assert len(result.rows) == 4
    assert str(seen[0].url) == settings.kev_url
    assert seen[0].method == "GET"
