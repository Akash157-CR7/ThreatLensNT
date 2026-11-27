"""Tests for the ASD's ACSC RSS collector, including XML attack samples."""

from datetime import UTC

import pytest

from app.collectors.asd_acsc import AsdAcscCollector, parse_feed
from app.collectors.base import CollectorError
from app.config import Settings
from tests.helpers import fixture_bytes, mock_client, serve

ALERTS = "asd_acsc/alerts_sample.xml"
ADVISORIES = "asd_acsc/advisories_sample.xml"


def rss(*items: str) -> bytes:
    """Wrap <item> snippets in a minimal RSS document."""
    return (
        '<?xml version="1.0"?><rss version="2.0"><channel><title>t</title>'
        + "".join(items)
        + "</channel></rss>"
    ).encode()


def item(
    title: str = "Critical vulnerabilities in Example products",
    link: str = "https://www.cyber.gov.au/alert/example",
    description: str = "Patch now.",
    pub_date: str = "Tue, 17 Nov 2026 12:41:43 +1100",
) -> str:
    return (
        f"<item><title>{title}</title><link>{link}</link>"
        f"<description>{description}</description><pubDate>{pub_date}</pubDate>"
        f"<guid>{link}</guid></item>"
    )


def test_parses_real_alerts_sample() -> None:
    result = parse_feed(fixture_bytes(ALERTS), "alert")
    assert result.invalid == 0
    assert len(result.rows) == 3
    first = result.rows[0]
    assert first["threat_type"] == "alert"
    assert first["title"] == "Vulnerabilities are moving quickly, so patch, protect, prevent"
    assert first["external_id"].startswith("https://www.cyber.gov.au/alert/")
    assert first["reference_url"] == first["external_id"]
    assert first["published_at"].tzinfo == UTC
    assert first["vendor"] is None
    # "&nbsp;" in the feed became a plain space: no HTML left in stored text.
    assert "&nbsp;" not in first["description"]
    assert "<" not in first["description"]


def test_parses_real_advisories_sample() -> None:
    result = parse_feed(fixture_bytes(ADVISORIES), "advisory")
    assert len(result.rows) == 2
    assert {row["threat_type"] for row in result.rows} == {"advisory"}


def test_pub_date_converted_to_utc() -> None:
    row = parse_feed(rss(item()), "alert").rows[0]
    assert row["published_at"].isoformat() == "2026-11-17T01:41:43+00:00"


def test_cve_ids_extracted_from_title_and_description() -> None:
    feed = rss(
        item(title="Fix CVE-2026-12345", description="&lt;p&gt;and cve-2026-99999&lt;/p&gt;")
    )
    assert parse_feed(feed, "alert").rows[0]["cve_ids"] == ["CVE-2026-12345", "CVE-2026-99999"]


def test_html_and_scripts_stripped_from_description() -> None:
    feed = rss(item(description="&lt;b&gt;Update&lt;/b&gt;&lt;script&gt;steal()&lt;/script&gt;"))
    assert parse_feed(feed, "alert").rows[0]["description"] == "Update"


@pytest.mark.parametrize(
    "bad_item",
    [
        item(link="https://evil.example.com/alert/x"),  # not cyber.gov.au
        item(link="http://www.cyber.gov.au/alert/x"),  # not HTTPS
        item(link="javascript:alert(1)"),
        item(pub_date="not a date"),
        item(title=""),
    ],
)
def test_suspicious_or_incomplete_items_are_skipped(bad_item: str) -> None:
    result = parse_feed(rss(item(), bad_item), "alert")
    assert len(result.rows) == 1
    assert result.invalid == 1


@pytest.mark.parametrize("attack", ["asd_acsc/xml_bomb.xml", "asd_acsc/xxe.xml"])
def test_xml_attacks_are_refused(attack: str) -> None:
    with pytest.raises(CollectorError, match="not safe"):
        parse_feed(fixture_bytes(attack), "alert")


def test_malformed_xml_raises() -> None:
    with pytest.raises(CollectorError):
        parse_feed(b"<rss><channel>", "alert")


def test_non_rss_document_raises() -> None:
    with pytest.raises(CollectorError, match="not RSS"):
        parse_feed(b'<feed xmlns="http://www.w3.org/2005/Atom"></feed>', "alert")


def test_collect_fetches_both_feeds(settings: Settings) -> None:
    handler = serve(
        {"/rss/alerts": fixture_bytes(ALERTS), "/rss/advisories": fixture_bytes(ADVISORIES)}
    )
    result = AsdAcscCollector(settings, mock_client(settings, handler)).collect()
    assert len(result.rows) == 5
    assert sorted({row["threat_type"] for row in result.rows}) == ["advisory", "alert"]
