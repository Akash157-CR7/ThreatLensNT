"""Load the alias table and the three fictional demo businesses.

Usage:
    python -m app.seed                  aliases + demo businesses (safe to re-run)
    python -m app.seed --aliases-only   just refresh the alias table
    python -m app.seed --remove-demo    delete the demo businesses and their assets
In Docker:  make seed   /   make seed-clean

Demo data is refused when ENVIRONMENT=production.
"""

import argparse
import sys
from collections.abc import Sequence

from app.config import get_settings
from app.db import get_session_factory
from app.inventory import ALIAS_FILE, DEMO_FILE
from app.inventory.schemas import AliasFile, InventoryFile, InventoryFileError, read_toml
from app.inventory.store import import_inventory, remove_demo_organisations, replace_aliases
from app.log_config import configure_logging


def main(argv: Sequence[str] | None = None) -> int:
    """Seed the database and print what changed."""
    parser = argparse.ArgumentParser(description="Load aliases and demo organisations.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--aliases-only", action="store_true", help="only load the alias table")
    group.add_argument("--remove-demo", action="store_true", help="delete demo organisations")
    args = parser.parse_args(argv)

    settings = get_settings()
    configure_logging(settings.log_level)
    wants_demo = not (args.aliases_only or args.remove_demo)
    if wants_demo and settings.environment == "production":
        print("Refusing to load demo businesses when ENVIRONMENT=production.", file=sys.stderr)
        return 1

    with get_session_factory()() as session:
        if args.remove_demo:
            removed = remove_demo_organisations(session)
            session.commit()
            print(f"Removed {removed} demo organisation(s) and their assets.")
            return 0
        try:
            aliases = read_toml(ALIAS_FILE, AliasFile)
            demo = read_toml(DEMO_FILE, InventoryFile) if wants_demo else None
        except InventoryFileError as exc:  # only if someone breaks a bundled file
            print(f"{exc.path}: {'; '.join(exc.problems)}", file=sys.stderr)
            return 1
        vendors, products = replace_aliases(session, aliases)
        print(f"Aliases: {vendors} vendor, {products} product.")
        if demo is not None:
            summary = import_inventory(session, demo)
            print(
                f"Demo businesses: {len(summary.organisations_created)} created, "
                f"{len(summary.organisations_updated)} updated, "
                f"{len(summary.organisations_unchanged)} unchanged; assets "
                f"{summary.assets_added} added, {summary.assets_updated} updated, "
                f"{summary.assets_removed} removed."
            )
        session.commit()
    if demo is not None:
        print("Next: make match   (matches collected threats to these businesses)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
