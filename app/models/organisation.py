"""organisations: the small businesses ThreatLens NT watches over."""

from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, DateTime, String, false, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base

if TYPE_CHECKING:
    from app.models.asset import Asset


class Organisation(Base):
    """One business, with a contact address for alerts.

    `is_demo` marks the fictional businesses created by `python -m app.seed`, so the
    dashboard can label them and `python -m app.seed --remove-demo` can delete them.
    """

    __tablename__ = "organisations"

    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200), unique=True)
    sector: Mapped[str] = mapped_column(String(100))
    town: Mapped[str] = mapped_column(String(100))
    contact_email: Mapped[str] = mapped_column(String(320))  # personal data: never log it
    is_demo: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    assets: Mapped[list["Asset"]] = relationship(
        back_populates="organisation",
        cascade="all, delete-orphan",
        passive_deletes=True,  # let the database's ON DELETE CASCADE do the work
        order_by="Asset.id",
    )
