"""Inventory storage against real Postgres: imports, syncing, constraints, aliases."""

from pathlib import Path
from textwrap import dedent

import pytest
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.inventory import ALIAS_FILE, DEMO_FILE
from app.inventory.schemas import AliasFile, InventoryFile, read_toml
from app.inventory.store import (
    import_inventory,
    list_organisations,
    load_alias_table,
    remove_demo_organisations,
    replace_aliases,
)
from app.models import Asset, Organisation, ProductAlias, VendorAlias

ORG = """
[[organisation]]
name = "Test Pty Ltd"
sector = "Retail"
town = "Palmerston"
contact_email = "owner@test-pty.example"
{extra}
  [[organisation.asset]]
  vendor = "Microsoft"
  product = "Windows"
  version = "11"
  category = "os"

  [[organisation.asset]]
  vendor = "Fortinet"
  product = "FortiGate"
  notes = "{notes}"
"""


def inventory(tmp_path: Path, text: str) -> InventoryFile:
    path = tmp_path / "inventory.toml"
    path.write_text(dedent(text), encoding="utf-8")
    return read_toml(path, InventoryFile)


def org_file(tmp_path: Path, *, extra: str = "", notes: str = "office firewall") -> InventoryFile:
    return inventory(tmp_path, ORG.format(extra=extra, notes=notes))


def count(session: Session, model: type) -> int:
    return session.scalar(select(func.count()).select_from(model)) or 0


def test_import_creates_organisation_and_assets(
    session_factory: sessionmaker[Session], tmp_path: Path
) -> None:
    with session_factory() as session:
        summary = import_inventory(session, org_file(tmp_path))
        session.commit()
    assert summary.organisations_created == ["Test Pty Ltd"]
    assert summary.assets_added == 2

    with session_factory() as session:
        org = session.scalars(select(Organisation)).one()
        assert (org.town, org.contact_email, org.is_demo) == (
            "Palmerston", "owner@test-pty.example", False,
        )  # fmt: skip
        assert [(a.product, a.version, a.category) for a in org.assets] == [
            ("Windows", "11", "os"),
            ("FortiGate", None, None),
        ]
        assert org.created_at is not None
        assert org.assets[0].updated_at is not None


def test_reimport_is_idempotent(session_factory: sessionmaker[Session], tmp_path: Path) -> None:
    for _ in range(2):
        with session_factory() as session:
            summary = import_inventory(session, org_file(tmp_path))
            session.commit()
    assert summary.organisations_unchanged == ["Test Pty Ltd"]
    assert (summary.assets_added, summary.assets_updated, summary.assets_removed) == (0, 0, 0)
    with session_factory() as session:
        assert count(session, Organisation) == 1
        assert count(session, Asset) == 2


def test_reimport_updates_in_place_and_keeps_ids(
    session_factory: sessionmaker[Session], tmp_path: Path
) -> None:
    with session_factory() as session:
        import_inventory(session, org_file(tmp_path))
        session.commit()
        ids_before = {a.product: a.id for a in session.scalars(select(Asset))}

    changed = org_file(tmp_path, notes="moved to the new office").model_copy()
    with session_factory() as session:
        summary = import_inventory(session, changed)
        session.commit()
        ids_after = {a.product: a.id for a in session.scalars(select(Asset))}
        firewall = session.scalars(select(Asset).where(Asset.product == "FortiGate")).one()
    assert summary.organisations_updated == ["Test Pty Ltd"]
    assert summary.assets_updated == 1
    assert ids_after == ids_before  # later phases reference asset ids
    assert firewall.notes == "moved to the new office"


def test_reimport_removes_assets_no_longer_listed(
    session_factory: sessionmaker[Session], tmp_path: Path
) -> None:
    with session_factory() as session:
        import_inventory(session, org_file(tmp_path))
        session.commit()
    smaller = ORG.split("  [[organisation.asset]]")[0] + (
        '  [[organisation.asset]]\n  vendor = "microsoft"\n'
        '  product = "WINDOWS"\n  version = "11"\n'
    )
    with session_factory() as session:
        summary = import_inventory(session, inventory(tmp_path, smaller.format(extra="")))
        session.commit()
        assert [a.vendor for a in session.scalars(select(Asset))] == ["microsoft"]
    # Matched ignoring case, so the Windows row was updated (new spelling), not replaced.
    assert (summary.assets_added, summary.assets_updated, summary.assets_removed) == (0, 1, 1)


def test_organisation_matched_by_name_ignoring_case(
    session_factory: sessionmaker[Session], tmp_path: Path
) -> None:
    with session_factory() as session:
        import_inventory(session, org_file(tmp_path))
        session.commit()
    renamed = ORG.replace("Test Pty Ltd", "TEST PTY LTD").format(extra="", notes="office firewall")
    with session_factory() as session:
        summary = import_inventory(session, inventory(tmp_path, renamed))
        session.commit()
        assert session.scalars(select(Organisation.name)).all() == ["TEST PTY LTD"]
    assert summary.organisations_updated == ["TEST PTY LTD"]


def test_organisations_not_in_file_are_untouched(
    session_factory: sessionmaker[Session], tmp_path: Path
) -> None:
    with session_factory() as session:
        import_inventory(session, read_toml(DEMO_FILE, InventoryFile))
        import_inventory(session, org_file(tmp_path))
        session.commit()
        assert count(session, Organisation) == 4


def test_deleting_organisation_deletes_its_assets(
    session_factory: sessionmaker[Session], tmp_path: Path
) -> None:
    with session_factory() as session:
        import_inventory(session, org_file(tmp_path))
        session.commit()
        session.delete(session.scalars(select(Organisation)).one())
        session.commit()
        assert count(session, Asset) == 0


def test_database_cascade_without_orm(
    session_factory: sessionmaker[Session], tmp_path: Path
) -> None:
    """ON DELETE CASCADE works even for a plain SQL delete (e.g. remove_demo)."""
    with session_factory() as session:
        import_inventory(session, read_toml(DEMO_FILE, InventoryFile))
        import_inventory(session, org_file(tmp_path))
        session.commit()
        assert remove_demo_organisations(session) == 3
        session.commit()
        assert session.scalars(select(Organisation.name)).all() == ["Test Pty Ltd"]
        assert count(session, Asset) == 2


def test_duplicate_asset_rejected_even_without_version(
    session_factory: sessionmaker[Session], tmp_path: Path
) -> None:
    """NULLS NOT DISTINCT: two version-less rows for the same product are duplicates."""
    with session_factory() as session:
        import_inventory(session, org_file(tmp_path))
        session.commit()
        org_id = session.scalars(select(Organisation.id)).one()
        session.add(Asset(organisation_id=org_id, vendor="Fortinet", product="FortiGate"))
        with pytest.raises(IntegrityError, match="uq_assets_org_vendor_product_version"):
            session.commit()


def test_category_check_constraint(session_factory: sessionmaker[Session], tmp_path: Path) -> None:
    with session_factory() as session:
        import_inventory(session, org_file(tmp_path))
        session.commit()
        org_id = session.scalars(select(Organisation.id)).one()
        session.add(Asset(organisation_id=org_id, vendor="X", product="Y", category="toaster"))
        with pytest.raises(IntegrityError, match="ck_assets_category_valid"):
            session.commit()


def test_organisation_name_unique(session_factory: sessionmaker[Session]) -> None:
    def org() -> Organisation:
        return Organisation(name="Dup", sector="s", town="t", contact_email="a@b.example")

    with session_factory() as session:
        session.add(org())
        session.commit()
        session.add(org())
        with pytest.raises(IntegrityError, match="uq_organisations_name"):
            session.commit()


def test_list_organisations_counts_assets(
    session_factory: sessionmaker[Session], tmp_path: Path
) -> None:
    with session_factory() as session:
        import_inventory(session, read_toml(DEMO_FILE, InventoryFile))
        session.add(Organisation(name="Empty", sector="s", town="t", contact_email="a@b.example"))
        session.commit()
        listed = [(org.name, n) for org, n in list_organisations(session)]
    assert listed == [
        ("Top End Ledger Co.", 10),
        ("Katherine River Trails", 9),
        ("Red Centre Community Hub", 8),
        ("Empty", 0),
    ]


def test_aliases_round_trip_through_database(session_factory: sessionmaker[Session]) -> None:
    aliases = read_toml(ALIAS_FILE, AliasFile)
    with session_factory() as session:
        replace_aliases(session, aliases)
        replace_aliases(session, aliases)  # replacing, not appending
        session.commit()
        assert load_alias_table(session) == aliases.to_table()
        assert count(session, VendorAlias) == len(aliases.to_table().vendors)


def test_any_vendor_and_scoped_alias_can_share_a_name(
    session_factory: sessionmaker[Session],
) -> None:
    with session_factory() as session:
        session.add_all([
            ProductAlias(vendor=None, alias="m365", canonical_vendor="microsoft",
                         canonical_product="office"),
            ProductAlias(vendor="microsoft", alias="m365", canonical_vendor="microsoft",
                         canonical_product="office"),
        ])  # fmt: skip
        session.commit()
        session.add(
            ProductAlias(vendor=None, alias="m365", canonical_vendor="x", canonical_product="y")
        )
        with pytest.raises(IntegrityError, match="uq_product_aliases_vendor_alias"):
            session.commit()  # NULLS NOT DISTINCT: two any-vendor rows clash
