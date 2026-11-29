"""vendor_aliases and product_aliases: map the many spellings of a product to one name.

Both tables hold *normalised* text (see app/inventory/normalise.py) and mirror
app/data/product_aliases.toml, which `python -m app.seed` loads.
"""

from sqlalchemy import String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


class VendorAlias(Base):
    """Another name for a vendor, e.g. "msft" -> "microsoft"."""

    __tablename__ = "vendor_aliases"

    id: Mapped[int] = mapped_column(primary_key=True)
    alias: Mapped[str] = mapped_column(String(255), unique=True)
    vendor: Mapped[str] = mapped_column(String(255))


class ProductAlias(Base):
    """Another name for a product, e.g. (fortinet, "fortigate") -> fortinet / "fortios".

    `vendor` is the canonical vendor the alias applies to, so ("microsoft", "office")
    can never capture Trend Micro's "OfficeScan". NULL means "any vendor", used only for
    unambiguous brand names such as "m365".
    """

    __tablename__ = "product_aliases"
    __table_args__ = (
        UniqueConstraint(
            "vendor",
            "alias",
            name="uq_product_aliases_vendor_alias",
            postgresql_nulls_not_distinct=True,
        ),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    vendor: Mapped[str | None] = mapped_column(String(255))
    alias: Mapped[str] = mapped_column(String(255))
    canonical_vendor: Mapped[str] = mapped_column(String(255))
    canonical_product: Mapped[str] = mapped_column(String(255))
