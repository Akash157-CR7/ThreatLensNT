"""ASD's ACSC (Australian Signals Directorate's Australian Cyber Security Centre) collector.

Feeds (RSS 2.0, verified 2026-11-28):
  https://www.cyber.gov.au/rss/alerts
  https://www.cyber.gov.au/rss/advisories
Licence: CC BY 4.0. Attribution required wherever this content is shown:
  "Source: ASD's ACSC, cyber.gov.au. (c) Commonwealth of Australia, CC BY 4.0."
No API key.

Items only carry title/link/description/date, with no structured vendor, product
or CVE fields, so we extract any CVE IDs from the text and keep the plain text
for keyword matching later.
"""

import logging
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any
from xml.etree.ElementTree import Element  # nosec B405 - type only; parsing uses defusedxml

from defusedxml import DefusedXmlException
from defusedxml.ElementTree import ParseError, fromstring
from pydantic import BaseModel, Field, ValidationError, field_validator

from app.collectors.base import Collector, CollectorError, ParseResult
from app.collectors.http import RetryPolicy, fetch_bytes
from app.collectors.text import extract_cve_ids, html_to_text, safe_http_url
from app.models import FeedSource, Threat

logger = logging.getLogger(__name__)

ALLOWED_LINK_HOSTS = frozenset({"www.cyber.gov.au", "cyber.gov.au"})
ATTRIBUTION = "Source: ASD's ACSC, cyber.gov.au. © Commonwealth of Australia, CC BY 4.0."


class AsdItem(BaseModel):
    """One RSS <item>, after HTML has been stripped."""

    title: str = Field(min_length=1, max_length=500)
    link: str
    description: str = Field(default="", max_length=5000)
    published_at: datetime
    guid: str | None = None

    @field_validator("link")
    @classmethod
    def link_on_cyber_gov_au(cls, value: str) -> str:
        """Only accept links to cyber.gov.au; anything else is suspicious."""
        safe = safe_http_url(value, ALLOWED_LINK_HOSTS)
        if safe is None or not safe.startswith("https://"):
            raise ValueError("link must be an https://www.cyber.gov.au/ URL")
        return safe

    @field_validator("published_at", mode="before")
    @classmethod
    def parse_rfc822(cls, value: Any) -> Any:
        """RSS dates look like 'Tue, 17 Nov 2026 12:41:43 +1100'; store as UTC."""
        if isinstance(value, str):
            try:
                return parsedate_to_datetime(value).astimezone(UTC)
            except (TypeError, ValueError) as exc:
                raise ValueError("invalid pubDate") from exc
        return value


def _text(item: Element, tag: str) -> str:
    found = item.find(tag)
    return (found.text or "").strip() if found is not None else ""


def to_row(item: AsdItem, kind: str, raw: dict[str, Any]) -> dict[str, Any]:
    """Map a validated RSS item onto the `threats` table columns."""
    return {
        "external_id": item.link,  # stable permalink; the guid is the same URL
        "threat_type": kind,  # "alert" or "advisory"
        "title": item.title,
        "vendor": None,
        "product": None,
        "description": item.description,
        "required_action": None,
        "severity": None,
        "ransomware_flag": False,
        "cve_ids": extract_cve_ids(item.title, item.description),
        "reference_url": item.link,
        "published_at": item.published_at,
        "due_date": None,
        "raw": raw,
    }


def parse_feed(payload: bytes, kind: str) -> ParseResult:
    """Parse one RSS document safely, skipping (and counting) bad items.

    defusedxml blocks XML attacks (entity expansion "billion laughs", external
    entities/XXE); we also forbid DTDs outright, which RSS never needs.
    """
    try:
        root = fromstring(payload, forbid_dtd=True)
    except (ParseError, DefusedXmlException) as exc:
        raise CollectorError(f"ASD {kind} feed is not safe, well-formed XML") from exc
    channel = root.find("channel")
    if root.tag != "rss" or channel is None:
        raise CollectorError(f"ASD {kind} feed is not RSS")

    result = ParseResult()
    for element in channel.findall("item"):
        raw = {
            "feed": kind,
            "title": _text(element, "title"),
            "link": _text(element, "link"),
            "description": _text(element, "description"),
            "pubDate": _text(element, "pubDate"),
            "guid": _text(element, "guid"),
        }
        try:
            item = AsdItem(
                title=html_to_text(raw["title"], max_length=500),
                link=raw["link"],
                description=html_to_text(raw["description"]),
                published_at=raw["pubDate"],
                guid=raw["guid"] or None,
            )
        except ValidationError:
            result.invalid += 1
            logger.warning("Skipping invalid ASD %s item %r", kind, raw["title"][:60])
            continue
        result.rows.append(to_row(item, kind, raw))
    return result


class AsdAcscCollector(Collector):
    """Fetches both ASD feeds; recorded as one run for the asd_acsc source."""

    source = FeedSource.ASD_ACSC
    model = Threat

    def feeds(self) -> dict[str, str]:
        return {
            "alert": self.settings.asd_alerts_url,
            "advisory": self.settings.asd_advisories_url,
        }

    def collect(self) -> ParseResult:
        combined = ParseResult()
        for kind, url in self.feeds().items():
            payload = fetch_bytes(
                self.client,
                url,
                max_bytes=self.settings.http_max_response_bytes,
                policy=RetryPolicy(max_attempts=self.settings.http_max_attempts),
            )
            result = parse_feed(payload, kind)
            combined.rows.extend(result.rows)
            combined.invalid += result.invalid
        return combined
