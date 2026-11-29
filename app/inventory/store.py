"""Database side of the inventory: load aliases, import inventory files, list data.

Every write function changes the session but does not commit. The caller commits
once, so an import either fully happens or not at all.
"""

from dataclasses import dataclass, field

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session, selectinload

from app.inventory.aliases import AliasTable
from app.inventory.schemas import AliasFile, AssetIn, InventoryFile, OrganisationIn
from app.models import Asset, Organisation, ProductAlias, VendorAlias


def load_alias_table(session: Session) -> AliasTable:
    """Read both alias tables into an in-memory AliasTable."""
    vendors = {row.alias: row.vendor for row in session.scalars(select(VendorAlias))}
    products = {
        (row.vendor, row.alias): (row.canonical_vendor, row.canonical_product)
        for row in session.scalars(select(ProductAlias))
    }
    return AliasTable(vendors=vendors, products=products)


def replace_aliases(session: Session, aliases: AliasFile) -> tuple[int, int]:
    """Make the alias tables match the alias file exactly. Returns (vendor, product) counts.

    The file is the single source of truth, so the tables are simply emptied and refilled.
    Nothing references alias rows, so their ids changing is harmless.
    """
    vendor_rows, product_rows = aliases.rows()
    session.execute(delete(VendorAlias))
    session.execute(delete(ProductAlias))
    session.add_all(VendorAlias(**row) for row in vendor_rows)
    session.add_all(ProductAlias(**row) for row in product_rows)
    session.flush()
    return len(vendor_rows), len(product_rows)


@dataclass
class ImportSummary:
    """What an import changed."""

    organisations_created: list[str] = field(default_factory=list)
    organisations_updated: list[str] = field(default_factory=list)
    organisations_unchanged: list[str] = field(default_factory=list)
    assets_added: int = 0
    assets_updated: int = 0
    assets_removed: int = 0


def import_inventory(session: Session, inventory: InventoryFile) -> ImportSummary:
    """Create or update every organisation in the file and sync its asset list.

    - Organisations are matched by name, ignoring case. Organisations that are not in
      the file are left alone.
    - For each organisation in the file, its assets become exactly those in the file:
      new ones are added, changed ones updated in place (keeping their id, which
      later phases reference), and missing ones removed.
    """
    summary = ImportSummary()
    for org_in in inventory.organisations:
        org = session.scalar(
            select(Organisation)
            .where(func.lower(Organisation.name) == org_in.name.casefold())
            .options(selectinload(Organisation.assets))
        )
        if org is None:
            org = Organisation(assets=[])
            session.add(org)
            _apply_organisation(org, org_in)
            _sync_assets(org, org_in.assets, summary)
            summary.organisations_created.append(org_in.name)
            continue
        changed = _apply_organisation(org, org_in)
        changed |= _sync_assets(org, org_in.assets, summary)
        names = summary.organisations_updated if changed else summary.organisations_unchanged
        names.append(org_in.name)
    session.flush()
    return summary


def _apply_organisation(org: Organisation, org_in: OrganisationIn) -> bool:
    """Copy the file's values onto `org`. Returns True if anything changed."""
    values = {
        "name": org_in.name,
        "sector": org_in.sector,
        "town": org_in.town,
        "contact_email": str(org_in.contact_email),
        "is_demo": org_in.demo,
    }
    changed = any(getattr(org, name, None) != value for name, value in values.items())
    for name, value in values.items():
        setattr(org, name, value)
    return changed


def _asset_key(asset: Asset) -> tuple[str, str, str]:
    return (asset.vendor.casefold(), asset.product.casefold(), (asset.version or "").casefold())


def _sync_assets(org: Organisation, wanted: list[AssetIn], summary: ImportSummary) -> bool:
    """Make `org.assets` match `wanted`. Returns True if anything changed."""
    before = (summary.assets_added, summary.assets_updated, summary.assets_removed)
    existing = {_asset_key(asset): asset for asset in org.assets}
    for asset_in in wanted:
        values = asset_in.model_dump(mode="json")  # plain strings, not enums
        current = existing.pop(asset_in.key(), None)
        if current is None:
            org.assets.append(Asset(**values))
            summary.assets_added += 1
        elif any(getattr(current, name) != value for name, value in values.items()):
            for name, value in values.items():
                setattr(current, name, value)
            summary.assets_updated += 1
    for leftover in existing.values():
        org.assets.remove(leftover)  # delete-orphan cascade removes the row
        summary.assets_removed += 1
    return before != (summary.assets_added, summary.assets_updated, summary.assets_removed)


def remove_demo_organisations(session: Session) -> int:
    """Delete every demo organisation (their assets go with them). Returns the count."""
    result = session.execute(delete(Organisation).where(Organisation.is_demo.is_(True)))
    return result.rowcount or 0


def list_organisations(session: Session) -> list[tuple[Organisation, int]]:
    """Every organisation with its asset count, ordered by id."""
    query = (
        select(Organisation, func.count(Asset.id))
        .outerjoin(Asset)
        .group_by(Organisation.id)
        .order_by(Organisation.id)
    )
    return [(org, count) for org, count in session.execute(query)]
