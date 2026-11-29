"""Resolve a (vendor, product) pair to one canonical name using the alias tables.

This module is pure: no database, no files. `AliasTable` is built from the database
(app/inventory/store.py) or straight from the alias file (app/inventory/schemas.py).

Resolution, in order:
1. Normalise both names, then swap the vendor for its canonical name if it has an
   alias ("MSFT" -> "microsoft").
2. Look the product up under that vendor, then under "any vendor".
3. If nothing matched and the product starts with the vendor's name, drop that
   prefix ("Synology NAS" from Synology -> "nas") and look it up again.
4. Otherwise keep the normalised names as they are.

There is deliberately no chaining (an alias never points at another alias), so a
bad alias file can never cause a loop.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum

from app.inventory.normalise import normalise


class Via(StrEnum):
    """How a canonical name was reached; shown in the CLI so the logic is visible."""

    PRODUCT_ALIAS = "product alias"
    VENDOR_ALIAS = "vendor alias"
    AS_WRITTEN = "as written"


@dataclass(frozen=True)
class CanonicalName:
    """The vendor/product pair that matching compares, plus how it was reached."""

    vendor: str
    product: str
    via: Via

    def __str__(self) -> str:
        return f"{self.vendor} / {self.product}"


@dataclass(frozen=True)
class AliasTable:
    """Normalised lookups.

    `vendors`:  alias -> canonical vendor
    `products`: (canonical vendor, or None for any vendor, alias) -> (vendor, product)
    """

    vendors: Mapping[str, str] = field(default_factory=dict)
    products: Mapping[tuple[str | None, str], tuple[str, str]] = field(default_factory=dict)

    def resolve(self, vendor: str, product: str) -> CanonicalName:
        """Return the canonical name for what a business or a feed calls a product."""
        written_vendor = normalise(vendor)
        canonical_vendor = self.vendors.get(written_vendor, written_vendor)
        name = normalise(product)

        hit = self._lookup(canonical_vendor, name)
        prefix = f"{canonical_vendor} "
        if hit is None and name.startswith(prefix):
            name = name.removeprefix(prefix)
            hit = self._lookup(canonical_vendor, name)
        if hit is not None and hit != (canonical_vendor, name):
            return CanonicalName(hit[0], hit[1], Via.PRODUCT_ALIAS)

        # No alias, or one that maps a name to itself (e.g. any-vendor "screenconnect").
        via = Via.VENDOR_ALIAS if canonical_vendor != written_vendor else Via.AS_WRITTEN
        return CanonicalName(canonical_vendor, name, via)

    def _lookup(self, vendor: str, product: str) -> tuple[str, str] | None:
        return self.products.get((vendor, product)) or self.products.get((None, product))
