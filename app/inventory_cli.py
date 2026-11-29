"""Look at and load the organisations and assets ThreatLens NT watches over.

Usage:
    python -m app.inventory_cli orgs                     list organisations
    python -m app.inventory_cli assets --org 1           one organisation's assets
    python -m app.inventory_cli aliases [--vendor cisco] the alias table
    python -m app.inventory_cli resolve "MSFT" "M365"    what a name resolves to
    python -m app.inventory_cli import my_business.toml  add/update organisations
In Docker:  docker compose run --rm worker python -m app.inventory_cli orgs  (or: make inventory)

Exit codes: 0 success, 1 not found / invalid file, 2 bad arguments.
"""

import argparse
import sys
from collections.abc import Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.cli_table import format_table, printable
from app.config import get_settings
from app.db import get_session_factory
from app.inventory.aliases import AliasTable
from app.inventory.normalise import normalise
from app.inventory.schemas import InventoryFile, InventoryFileError, read_toml
from app.inventory.store import import_inventory, list_organisations, load_alias_table
from app.log_config import configure_logging
from app.models import Organisation, ProductAlias, VendorAlias


def show_organisations(session: Session) -> str:
    rows = [
        (org.id, org.name, org.town, org.sector, count, "yes" if org.is_demo else "")
        for org, count in list_organisations(session)
    ]
    if not rows:
        return "No organisations yet. Load the demo ones with: python -m app.seed"
    return format_table(["id", "name", "town", "sector", "assets", "demo"], rows)


def show_assets(session: Session, org_id: int) -> str | None:
    org = session.get(Organisation, org_id)
    if org is None:
        return None
    table = load_alias_table(session)
    title = f"{printable(org.name)} ({printable(org.town)}): {len(org.assets)} assets"
    if org.is_demo:
        title += "  [fictional demo business]"
    rows = []
    for asset in org.assets:
        canonical = table.resolve(asset.vendor, asset.product)
        rows.append(
            (asset.id, asset.vendor, asset.product, asset.version, asset.category,
             f"{canonical}  ({canonical.via})")
        )  # fmt: skip
    headers = ["id", "vendor", "product", "version", "category", "resolves to"]
    return f"{title}\n\n{format_table(headers, rows)}" if rows else title


def show_aliases(session: Session, vendor: str | None) -> str:
    vendor_query = select(VendorAlias).order_by(VendorAlias.vendor, VendorAlias.alias)
    product_query = select(ProductAlias).order_by(
        ProductAlias.vendor.nulls_first(), ProductAlias.canonical_product, ProductAlias.alias
    )
    if vendor:
        key = normalise(vendor)
        vendor_query = vendor_query.where(VendorAlias.vendor == key)
        product_query = product_query.where(
            (ProductAlias.vendor == key) | (ProductAlias.canonical_vendor == key)
        )
    vendors = [(v.alias, v.vendor) for v in session.scalars(vendor_query)]
    products = [
        (p.vendor or "(any vendor)", p.alias, f"{p.canonical_vendor} / {p.canonical_product}")
        for p in session.scalars(product_query)
    ]
    if not vendors and not products:
        return "No aliases loaded. Load them with: python -m app.seed --aliases-only"
    return "\n\n".join([
        f"Vendor aliases ({len(vendors)})\n" + format_table(["alias", "vendor"], vendors),
        f"Product aliases ({len(products)})\n"
        + format_table(["only for vendor", "alias", "resolves to"], products),
    ])  # fmt: skip


def show_resolution(table: AliasTable, vendor: str, product: str) -> str:
    canonical = table.resolve(vendor, product)
    return f"{printable(vendor)} / {printable(product)}  ->  {canonical}  ({canonical.via})"


def run_import(session: Session, path: str) -> str:
    inventory = read_toml(path, InventoryFile)  # raises before touching the database
    summary = import_inventory(session, inventory)
    session.commit()
    lines = [f"Imported {printable(path)}"]
    for label, names in (
        ("created", summary.organisations_created),
        ("updated", summary.organisations_updated),
        ("unchanged", summary.organisations_unchanged),
    ):
        if names:
            lines.append(f"  organisations {label}: {', '.join(map(printable, names))}")
    lines.append(
        f"  assets: {summary.assets_added} added, {summary.assets_updated} updated, "
        f"{summary.assets_removed} removed"
    )
    lines.append("Next: make match   (or wait for the worker's next run)")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Organisations, assets and product aliases.")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("orgs", help="list organisations")
    assets = commands.add_parser("assets", help="list one organisation's assets")
    assets.add_argument("--org", type=int, required=True, metavar="ID", help="organisation id")
    aliases = commands.add_parser("aliases", help="list the alias tables")
    aliases.add_argument("--vendor", help="only aliases for this vendor")
    resolve = commands.add_parser("resolve", help="show what a vendor/product resolves to")
    resolve.add_argument("vendor")
    resolve.add_argument("product")
    load = commands.add_parser("import", help="create/update organisations from a TOML file")
    load.add_argument("path", help="inventory file (see docs/INVENTORY.md)")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run one command, print its output, return the exit code."""
    args = build_parser().parse_args(argv)
    configure_logging(get_settings().log_level)

    with get_session_factory()() as session:
        try:
            if args.command == "orgs":
                print(show_organisations(session))
            elif args.command == "assets":
                output = show_assets(session, args.org)
                if output is None:
                    print(f"No organisation with id {args.org}.", file=sys.stderr)
                    return 1
                print(output)
            elif args.command == "aliases":
                print(show_aliases(session, args.vendor))
            elif args.command == "resolve":
                print(show_resolution(load_alias_table(session), args.vendor, args.product))
            else:
                print(run_import(session, args.path))
        except InventoryFileError as exc:
            print(
                f"{printable(exc.path, 200)}: not imported, nothing was changed.", file=sys.stderr
            )
            for problem in exc.problems:
                print(f"  - {printable(problem, 300)}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
