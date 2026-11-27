"""abuse.ch ThreatFox collector: recent indicators of compromise (IOCs).

API docs: https://threatfox.abuse.ch/api/ (verified 2026-11-28)
Auth: free Auth-Key from https://auth.abuse.ch/, sent in the `Auth-Key` header
      (never in the URL, so it can't leak into logs or browser history).
Terms: https://abuse.ch/terms-of-use/ - not-for-profit use only for free accounts;
       no high-volume harvesting. We make one small query every few hours.
"""

import json
import logging
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from app.collectors.base import Collector, CollectorError, ParseResult
from app.collectors.http import FetchError, RetryPolicy, fetch_bytes
from app.collectors.text import safe_http_url
from app.models import FeedSource, Ioc

logger = logging.getLogger(__name__)

TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"  # ThreatFox sends e.g. "2020-12-08 13:36:27 UTC"


def parse_threatfox_time(value: Any) -> datetime | None:
    """Parse ThreatFox's "YYYY-MM-DD HH:MM:SS UTC" timestamps into aware UTC datetimes."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value
    text = str(value).strip().removesuffix("UTC").strip()
    return datetime.strptime(text, TIMESTAMP_FORMAT).replace(tzinfo=UTC)


class ThreatFoxIoc(BaseModel):
    """One IOC from the get_iocs response."""

    model_config = ConfigDict(extra="allow", str_strip_whitespace=True)

    id: str = Field(min_length=1, max_length=64)
    ioc: str = Field(min_length=1, max_length=4096)
    ioc_type: str = Field(min_length=1, max_length=32)
    threat_type: str = Field(min_length=1, max_length=64)
    malware: str | None = Field(default=None, max_length=255)
    malware_printable: str | None = Field(default=None, max_length=255)
    malware_alias: str | None = None  # comma-separated in the API
    confidence_level: int = Field(ge=0, le=100)
    first_seen: datetime
    last_seen: datetime | None = None
    reference: str | None = None
    tags: list[str] | None = None

    @field_validator("id", mode="before")
    @classmethod
    def id_as_string(cls, value: Any) -> Any:
        return str(value) if isinstance(value, int) else value

    @field_validator("first_seen", "last_seen", mode="before")
    @classmethod
    def parse_times(cls, value: Any) -> datetime | None:
        return parse_threatfox_time(value)


class ThreatFoxResponse(BaseModel):
    """Top-level response: a status plus (when "ok") a list of IOCs."""

    query_status: str
    data: list[dict[str, Any]] | str | None = None


def to_row(item: ThreatFoxIoc, raw: dict[str, Any]) -> dict[str, Any]:
    """Map a validated IOC onto the `iocs` table columns."""
    aliases = [a.strip() for a in (item.malware_alias or "").split(",") if a.strip()]
    return {
        "external_id": item.id,
        "ioc": item.ioc,
        "ioc_type": item.ioc_type,
        "threat_type": item.threat_type,
        "malware": item.malware,
        "malware_printable": item.malware_printable,
        "malware_aliases": aliases,
        "confidence_level": item.confidence_level,
        "first_seen_at": item.first_seen,
        "last_seen_at": item.last_seen,
        "reference_url": safe_http_url(item.reference),
        "tags": [t[:255] for t in (item.tags or [])],
        "raw": raw,
    }


def parse_response(payload: bytes) -> ParseResult:
    """Validate a get_iocs response, skipping (and counting) bad IOCs."""
    try:
        document = json.loads(payload)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise CollectorError("ThreatFox response is not valid JSON") from exc
    response = ThreatFoxResponse.model_validate(document)

    if response.query_status == "no_result":
        return ParseResult()  # nothing new in the time window; not an error
    if response.query_status != "ok":
        # e.g. an invalid or missing Auth-Key. The status is safe to record.
        raise CollectorError(f"ThreatFox query_status={response.query_status[:50]!r}")
    if not isinstance(response.data, list):
        raise CollectorError("ThreatFox response has no IOC list")

    result = ParseResult()
    for raw in response.data:
        try:
            result.rows.append(to_row(ThreatFoxIoc.model_validate(raw), raw))
        except ValidationError:
            result.invalid += 1
            logger.warning("Skipping invalid ThreatFox IOC id=%r", str(raw.get("id", "?"))[:20])
    return result


class ThreatFoxCollector(Collector):
    """Fetches IOCs first seen in the last `THREATFOX_DAYS` days."""

    source = FeedSource.THREATFOX
    model = Ioc

    def skip_reason(self) -> str | None:
        if not self.settings.threatfox_key_configured():
            return "THREATFOX_AUTH_KEY not set (get a free key at https://auth.abuse.ch/)"
        return None

    def secret_values(self) -> list[str]:
        key = self.settings.threatfox_auth_key
        return [key.get_secret_value()] if key else []

    def collect(self) -> ParseResult:
        key = self.settings.threatfox_auth_key
        if key is None:  # guarded by skip_reason; kept for type safety
            raise CollectorError("ThreatFox Auth-Key missing")
        try:
            payload = fetch_bytes(
                self.client,
                self.settings.threatfox_api_url,
                method="POST",
                headers={"Auth-Key": key.get_secret_value()},
                json={"query": "get_iocs", "days": self.settings.threatfox_days},
                max_bytes=self.settings.http_max_response_bytes,
                policy=RetryPolicy(max_attempts=self.settings.http_max_attempts),
            )
        except FetchError as exc:
            # ThreatFox answers a missing/invalid key with HTTP 401 (verified 2026-11-28).
            if exc.status_code in {401, 403}:
                raise CollectorError(
                    f"ThreatFox rejected the Auth-Key (HTTP {exc.status_code}); "
                    "check THREATFOX_AUTH_KEY in .env"
                ) from exc
            raise
        return parse_response(payload)
