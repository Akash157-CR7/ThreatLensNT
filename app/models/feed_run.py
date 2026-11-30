"""feed_runs: one row per collection attempt, so feed health is visible and auditable."""

from datetime import datetime
from enum import StrEnum

from sqlalchemy import CheckConstraint, DateTime, Index, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class FeedSource(StrEnum):
    """Every data source ThreatLens NT collects from."""

    CISA_KEV = "cisa_kev"
    THREATFOX = "threatfox"
    ASD_ACSC = "asd_acsc"
    MITRE_ATTACK = "mitre_attack"  # technique context, not threats (app/attack/)


class RunStatus(StrEnum):
    """Outcome of one collection run."""

    RUNNING = "running"  # started, not finished (or the worker crashed mid-run)
    SUCCESS = "success"  # every record was valid and stored
    PARTIAL = "partial"  # stored the valid records, skipped some invalid ones
    FAILED = "failed"  # nothing stored (fetch error, unparseable document, ...)
    SKIPPED = "skipped"  # not configured, e.g. no ThreatFox Auth-Key


def _in(column: str, values: type[StrEnum]) -> str:
    """Build a SQL CHECK expression limiting a column to an enum's values."""
    allowed = ", ".join(f"'{v.value}'" for v in values)
    return f"{column} IN ({allowed})"


class FeedRun(Base):
    """A single run of one collector."""

    __tablename__ = "feed_runs"
    __table_args__ = (
        CheckConstraint(_in("source", FeedSource), name="source_valid"),
        CheckConstraint(_in("status", RunStatus), name="status_valid"),
        # Serves "latest run per feed" on the dashboard.
        Index("ix_feed_runs_source_started_at", "source", "started_at"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    source: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    items_seen: Mapped[int] = mapped_column(Integer, default=0)
    items_new: Mapped[int] = mapped_column(Integer, default=0)
    items_updated: Mapped[int] = mapped_column(Integer, default=0)
    items_invalid: Mapped[int] = mapped_column(Integer, default=0)
    # Short, sanitised summary only: never a stack trace, URL with secrets, or API key.
    error: Mapped[str | None] = mapped_column(String(500))
