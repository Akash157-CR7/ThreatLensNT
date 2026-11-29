"""alerts and alert_items: the emails we sent (or tried to), and what each covered."""

from datetime import datetime
from enum import StrEnum

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base


class AlertKind(StrEnum):
    """Which email this is (docs/ALERTS.md)."""

    FIRST = "first"  # one-off summary of everything already matched
    IMMEDIATE = "immediate"  # new high-risk matches, sent straight away
    DIGEST = "digest"  # the week's other new matches


class AlertStatus(StrEnum):
    """Outbox state: saved as pending, then sent, or failed (retried later)."""

    PENDING = "pending"
    SENT = "sent"
    FAILED = "failed"


def _in(column: str, values: type[StrEnum]) -> str:
    return f"{column} IN ({', '.join(repr(v.value) for v in values)})"


class Alert(Base):
    """One email to one organisation. The rendered email is stored as it was sent."""

    __tablename__ = "alerts"
    __table_args__ = (
        CheckConstraint(_in("kind", AlertKind), name="kind_valid"),
        CheckConstraint(_in("status", AlertStatus), name="status_valid"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    organisation_id: Mapped[int] = mapped_column(
        ForeignKey("organisations.id", ondelete="CASCADE"), index=True
    )
    kind: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(16))
    recipient: Mapped[str] = mapped_column(String(320))
    subject: Mapped[str] = mapped_column(String(300))
    body_text: Mapped[str] = mapped_column(Text)
    body_html: Mapped[str] = mapped_column(Text)
    attempts: Mapped[int] = mapped_column(SmallInteger, default=0, server_default="0")
    last_error: Mapped[str | None] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    items: Mapped[list["AlertItem"]] = relationship(
        back_populates="alert", cascade="all, delete-orphan", passive_deletes=True
    )


class AlertItem(Base):
    """One (asset, threat) pair covered by an alert.

    UNIQUE (asset_id, threat_id) is what makes "never send the same match twice" a
    database rule rather than a hope: a second alert for the pair cannot be saved.
    """

    __tablename__ = "alert_items"
    __table_args__ = (
        UniqueConstraint("asset_id", "threat_id", name="uq_alert_items_asset_id_threat_id"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    alert_id: Mapped[int] = mapped_column(ForeignKey("alerts.id", ondelete="CASCADE"), index=True)
    asset_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"))
    threat_id: Mapped[int] = mapped_column(ForeignKey("threats.id", ondelete="CASCADE"), index=True)
    score: Mapped[int] = mapped_column(SmallInteger)  # risk score when it was sent

    alert: Mapped[Alert] = relationship(back_populates="items")
