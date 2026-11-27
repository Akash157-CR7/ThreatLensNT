"""CISA Known Exploited Vulnerabilities (KEV) catalogue collector.

Source: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
Format: one JSON document, schema published by CISA (verified 2026-11-28).
Licence: CC0 1.0 (public domain dedication). No API key.

Every KEV entry is, by definition, being actively exploited, which is why this
is ThreatLens NT's primary source.
"""

import json
import logging
from datetime import UTC, date, datetime, time
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from app.collectors.base import Collector, CollectorError, ParseResult
from app.collectors.http import RetryPolicy, fetch_bytes
from app.models import FeedSource, Threat

logger = logging.getLogger(__name__)

NVD_URL = "https://nvd.nist.gov/vuln/detail/{cve_id}"


class KevVulnerability(BaseModel):
    """One catalogue entry. Field rules follow CISA's published JSON schema."""

    model_config = ConfigDict(extra="allow", str_strip_whitespace=True)

    cve_id: str = Field(alias="cveID", pattern=r"^CVE-\d{4}-\d{4,19}$")
    vendor_project: str = Field(alias="vendorProject", min_length=1, max_length=255)
    product: str = Field(min_length=1, max_length=255)
    vulnerability_name: str = Field(alias="vulnerabilityName", min_length=1, max_length=500)
    date_added: date = Field(alias="dateAdded")
    short_description: str = Field(alias="shortDescription")
    required_action: str = Field(alias="requiredAction")
    due_date: date = Field(alias="dueDate")
    # Optional in the schema. "Known" means used in ransomware campaigns.
    known_ransomware_campaign_use: str = Field(
        default="Unknown", alias="knownRansomwareCampaignUse"
    )
    forensic_triage: str | None = Field(default=None, alias="forensicTriage")  # BOD 26-04
    notes: str = ""
    cwes: list[str] = Field(default_factory=list)


class KevCatalog(BaseModel):
    """The top-level document. Entries are validated one by one (see parse_catalog)."""

    model_config = ConfigDict(extra="allow")

    catalog_version: str = Field(alias="catalogVersion")
    date_released: datetime = Field(alias="dateReleased")
    count: int = Field(ge=0)
    vulnerabilities: list[dict[str, Any]]


def to_row(entry: KevVulnerability, raw: dict[str, Any]) -> dict[str, Any]:
    """Map a validated KEV entry onto the `threats` table columns."""
    return {
        "external_id": entry.cve_id,
        "threat_type": "vulnerability",
        "title": entry.vulnerability_name,
        "vendor": entry.vendor_project,
        "product": entry.product,
        "description": entry.short_description,
        "required_action": entry.required_action,
        "severity": None,  # KEV has no CVSS score; NVD enrichment is a later phase
        "ransomware_flag": entry.known_ransomware_campaign_use.lower() == "known",
        "cve_ids": [entry.cve_id],
        "reference_url": NVD_URL.format(cve_id=entry.cve_id),
        "published_at": datetime.combine(entry.date_added, time.min, tzinfo=UTC),
        "due_date": entry.due_date,
        "raw": raw,
    }


def parse_catalog(payload: bytes) -> ParseResult:
    """Validate the catalogue; skip (and count) individual bad entries.

    A broken *document* raises (the run fails); a broken *entry* is skipped
    (the run is "partial") so one typo upstream can't block 1,800 good records.
    """
    try:
        document = json.loads(payload)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise CollectorError("KEV feed is not valid JSON") from exc
    catalog = KevCatalog.model_validate(document)

    result = ParseResult()
    for raw in catalog.vulnerabilities:
        try:
            result.rows.append(to_row(KevVulnerability.model_validate(raw), raw))
        except ValidationError:
            result.invalid += 1
            logger.warning("Skipping invalid KEV entry %r", str(raw.get("cveID", "?"))[:40])

    if catalog.count != len(catalog.vulnerabilities):
        logger.warning(
            "KEV count field (%s) differs from entries received (%s)",
            catalog.count, len(catalog.vulnerabilities),
        )  # fmt: skip
    return result


class CisaKevCollector(Collector):
    """Downloads and parses the full KEV catalogue (about 2 MB)."""

    source = FeedSource.CISA_KEV
    model = Threat

    def collect(self) -> ParseResult:
        payload = fetch_bytes(
            self.client,
            self.settings.kev_url,
            max_bytes=self.settings.http_max_response_bytes,
            policy=RetryPolicy(max_attempts=self.settings.http_max_attempts),
        )
        return parse_catalog(payload)
