"""iocs: indicators of compromise (malicious domains, IPs, URLs, file hashes).

Kept separate from `threats` (see docs/decisions/0003): IOCs describe attacker
infrastructure, not software a business runs, so they are never matched to assets.
They give context (which malware is active) on the dashboard.
"""

from datetime import datetime
from typing import Any

from sqlalchemy import CheckConstraint, DateTime, SmallInteger, String, Text, UniqueConstraint, func
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class Ioc(Base):
    """One indicator of compromise.

    Security note: `ioc` values are live malicious URLs/domains. They are stored as
    plain text and must never be rendered as clickable links.
    """

    __tablename__ = "iocs"
    __table_args__ = (
        UniqueConstraint("source", "external_id", name="uq_iocs_source_external_id"),
        CheckConstraint("confidence_level BETWEEN 0 AND 100", name="confidence_level_range"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    source: Mapped[str] = mapped_column(String(32))
    external_id: Mapped[str] = mapped_column(String(64))
    ioc: Mapped[str] = mapped_column(Text)
    ioc_type: Mapped[str] = mapped_column(String(32))
    threat_type: Mapped[str] = mapped_column(String(64))
    malware: Mapped[str | None] = mapped_column(String(255), index=True)
    malware_printable: Mapped[str | None] = mapped_column(String(255))
    malware_aliases: Mapped[list[str]] = mapped_column(ARRAY(String(255)), default=list)
    confidence_level: Mapped[int] = mapped_column(SmallInteger)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    reference_url: Mapped[str | None] = mapped_column(String(2048))
    tags: Mapped[list[str]] = mapped_column(ARRAY(String(255)), default=list)
    raw: Mapped[dict[str, Any]] = mapped_column(JSONB)
    content_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
