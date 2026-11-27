"""threats: vulnerabilities and advisories that can be matched to a business's software."""

from datetime import date, datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class Threat(Base):
    """One item from a feed, normalised to a common shape.

    `raw` keeps the original record so nothing from the source is lost, and
    `content_hash` lets re-collection tell "unchanged" apart from "updated".
    """

    __tablename__ = "threats"
    __table_args__ = (
        UniqueConstraint("source", "external_id", name="uq_threats_source_external_id"),
        CheckConstraint(
            "threat_type IN ('vulnerability', 'alert', 'advisory')", name="threat_type_valid"
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    source: Mapped[str] = mapped_column(String(32))
    external_id: Mapped[str] = mapped_column(String(512))  # CVE ID, or advisory URL
    threat_type: Mapped[str] = mapped_column(String(16))
    title: Mapped[str] = mapped_column(String(500))
    vendor: Mapped[str | None] = mapped_column(String(255))
    product: Mapped[str | None] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text)
    required_action: Mapped[str | None] = mapped_column(Text)
    severity: Mapped[str | None] = mapped_column(String(16))  # filled from NVD later
    ransomware_flag: Mapped[bool] = mapped_column(Boolean, default=False)
    cve_ids: Mapped[list[str]] = mapped_column(ARRAY(String(32)), default=list)
    reference_url: Mapped[str | None] = mapped_column(String(2048))
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    due_date: Mapped[date | None] = mapped_column(Date)
    raw: Mapped[dict[str, Any]] = mapped_column(JSONB)
    content_hash: Mapped[str] = mapped_column(String(64))
    first_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
