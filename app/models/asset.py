"""assets: the software and devices each business runs, as the business describes them."""

from datetime import datetime
from enum import StrEnum
from typing import TYPE_CHECKING

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, String, Text, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base

if TYPE_CHECKING:
    from app.models.organisation import Organisation


class AssetCategory(StrEnum):
    """What an asset is for, so alerts can say "your firewall" rather than "FortiOS"."""

    OS = "os"
    OFFICE = "office"
    EMAIL = "email"
    BROWSER = "browser"
    FIREWALL = "firewall"
    ROUTER = "router"
    WIFI = "wifi"
    NAS = "nas"
    BACKUP = "backup"
    REMOTE_ACCESS = "remote-access"
    SECURITY = "security"
    WEBSITE = "website"
    ACCOUNTING = "accounting"
    POS = "pos"
    MOBILE = "mobile"
    OTHER = "other"


def _category_check() -> str:
    allowed = ", ".join(f"'{c.value}'" for c in AssetCategory)
    return f"category IN ({allowed})"


class Asset(Base):
    """One product a business uses.

    Names are stored exactly as entered. The canonical vendor/product used for
    matching is worked out when needed (see app/inventory/aliases.py), so adding an
    alias takes effect immediately without rewriting any rows.
    """

    __tablename__ = "assets"
    __table_args__ = (
        # One row per product+version per business. NULLS NOT DISTINCT makes two
        # rows with no version count as duplicates too (PostgreSQL 15+).
        UniqueConstraint(
            "organisation_id",
            "vendor",
            "product",
            "version",
            name="uq_assets_org_vendor_product_version",
            postgresql_nulls_not_distinct=True,
        ),
        CheckConstraint(_category_check(), name="category_valid"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    organisation_id: Mapped[int] = mapped_column(
        ForeignKey("organisations.id", ondelete="CASCADE"), index=True
    )
    vendor: Mapped[str] = mapped_column(String(255))
    product: Mapped[str] = mapped_column(String(255))
    version: Mapped[str | None] = mapped_column(String(100))
    category: Mapped[str | None] = mapped_column(String(32))
    notes: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    organisation: Mapped["Organisation"] = relationship(back_populates="assets")
