"""matches: a threat that affects a product one of our businesses runs."""

from datetime import datetime
from enum import StrEnum

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    SmallInteger,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class MatchMethod(StrEnum):
    """How the engine decided a threat is about an asset (docs/MATCHING.md)."""

    EXACT = "exact"  # canonical names are identical
    COMPONENT = "component"  # one part of a combined name, e.g. "iOS and iPadOS"
    DESCRIPTION = "description"  # a KEV "Multiple Products" entry names the product
    FUZZY = "fuzzy"  # similar product name from the same vendor
    TEXT = "text"  # an ASD alert/advisory mentions the vendor and product


class MatchStatus(StrEnum):
    """Where a match stands. The engine sets the first two; a person sets the last two."""

    MATCHED = "matched"
    NEEDS_REVIEW = "needs_review"
    CONFIRMED = "confirmed"
    DISMISSED = "dismissed"


# Decisions a person made. Re-running the matcher never changes or deletes these.
HUMAN_STATUSES = frozenset({MatchStatus.CONFIRMED, MatchStatus.DISMISSED})


def _in(column: str, values: type[StrEnum]) -> str:
    return f"{column} IN ({', '.join(repr(v.value) for v in values)})"


class Match(Base):
    """One (asset, threat) pair, with the engine's confidence and the risk score."""

    __tablename__ = "matches"
    __table_args__ = (
        UniqueConstraint("asset_id", "threat_id", name="uq_matches_asset_id_threat_id"),
        CheckConstraint(_in("method", MatchMethod), name="method_valid"),
        CheckConstraint(_in("status", MatchStatus), name="status_valid"),
        CheckConstraint("confidence >= 0 AND confidence <= 1", name="confidence_range"),
        CheckConstraint("score >= 0 AND score <= 100", name="score_range"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    # Also reachable through the asset, but stored so per-business queries stay simple.
    organisation_id: Mapped[int] = mapped_column(
        ForeignKey("organisations.id", ondelete="CASCADE"), index=True
    )
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"))
    threat_id: Mapped[int] = mapped_column(ForeignKey("threats.id", ondelete="CASCADE"), index=True)
    method: Mapped[str] = mapped_column(String(16))
    confidence: Mapped[float] = mapped_column(Float)
    score: Mapped[int] = mapped_column(SmallInteger)
    status: Mapped[str] = mapped_column(String(16))
    reason: Mapped[str] = mapped_column(String(500))  # plain-English "why", for people
    first_matched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    last_matched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    reviewed_by_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"))
