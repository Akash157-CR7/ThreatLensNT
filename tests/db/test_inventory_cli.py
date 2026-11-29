"""The inventory and seed commands, end to end against the test database."""

from pathlib import Path

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app import inventory_cli, seed
from app.models import Asset, Organisation

GOOD = """
[[organisation]]
name = "Darwin Dive Supplies"
sector = "Retail"
town = "Darwin"
contact_email = "shop@darwindive.example"

  [[organisation.asset]]
  vendor = "MSFT"
  product = "M365"
  category = "office"
"""


@pytest.fixture(autouse=True)
def use_test_database(
    monkeypatch: pytest.MonkeyPatch, session_factory: sessionmaker[Session]
) -> None:
    for module in (inventory_cli, seed):
        monkeypatch.setattr(module, "get_session_factory", lambda: session_factory)


def run(capsys: pytest.CaptureFixture[str], module, *args: str) -> tuple[int, str, str]:
    code = module.main(list(args))
    out, err = capsys.readouterr()
    return code, out, err


def org_count(session_factory: sessionmaker[Session]) -> int:
    with session_factory() as session:
        return session.scalar(select(func.count()).select_from(Organisation)) or 0


# ---------------------------------------------------------------- seed


def test_seed_loads_aliases_and_demo(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(capsys, seed)
    assert code == 0
    assert "Demo businesses: 3 created, 0 updated, 0 unchanged; assets 27 added" in out


def test_seed_twice_changes_nothing(capsys: pytest.CaptureFixture[str]) -> None:
    run(capsys, seed)
    _, out, _ = run(capsys, seed)
    assert "0 created, 0 updated, 3 unchanged; assets 0 added, 0 updated, 0 removed" in out


def test_seed_aliases_only(
    capsys: pytest.CaptureFixture[str], session_factory: sessionmaker[Session]
) -> None:
    code, out, _ = run(capsys, seed, "--aliases-only")
    assert code == 0
    assert "Aliases:" in out
    assert "Demo" not in out
    assert org_count(session_factory) == 0


def test_seed_remove_demo_keeps_real_organisations(
    capsys: pytest.CaptureFixture[str], session_factory: sessionmaker[Session], tmp_path: Path
) -> None:
    (tmp_path / "real.toml").write_text(GOOD)
    run(capsys, seed)
    run(capsys, inventory_cli, "import", str(tmp_path / "real.toml"))
    code, out, _ = run(capsys, seed, "--remove-demo")
    assert code == 0
    assert "Removed 3 demo organisation(s)" in out
    with session_factory() as session:
        assert session.scalars(select(Organisation.name)).all() == ["Darwin Dive Supplies"]


def test_seed_refuses_demo_in_production(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    session_factory: sessionmaker[Session],
) -> None:
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("DB_APP_PASSWORD", "a-real-looking-password-123")
    code, _, err = run(capsys, seed)
    assert code == 1
    assert "Refusing" in err
    assert org_count(session_factory) == 0
    assert run(capsys, seed, "--aliases-only")[0] == 0  # aliases are fine in production


def test_seed_reports_broken_bundled_file(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    broken = tmp_path / "aliases.toml"
    broken.write_text("[[vendor]]\ncanonical = 'x'\naliases = []\n")
    monkeypatch.setattr(seed, "ALIAS_FILE", broken)
    code, _, err = run(capsys, seed)
    assert code == 1
    assert "aliases" in err


# ---------------------------------------------------------------- inventory_cli


def test_orgs_when_empty(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(capsys, inventory_cli, "orgs")
    assert code == 0
    assert "python -m app.seed" in out


def test_orgs_lists_demo_businesses(capsys: pytest.CaptureFixture[str]) -> None:
    run(capsys, seed)
    _, out, _ = run(capsys, inventory_cli, "orgs")
    lines = out.splitlines()
    assert lines[0].split() == ["id", "name", "town", "sector", "assets", "demo"]
    assert "Top End Ledger Co." in lines[2]
    assert "Darwin" in lines[2]
    assert lines[2].rstrip().endswith("yes")
    assert "Alice Springs" in lines[4]


def test_assets_shows_canonical_names(capsys: pytest.CaptureFixture[str]) -> None:
    run(capsys, seed)
    code, out, _ = run(capsys, inventory_cli, "assets", "--org", "3")
    assert code == 0
    assert "Red Centre Community Hub (Alice Springs): 8 assets  [fictional demo business]" in out
    assert "sonicwall / sonicos  (product alias)" in out
    assert "microsoft / sharepoint online  (as written)" in out
    assert "trend micro / worry free business security  (as written)" in out


def test_assets_for_unknown_org(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, err = run(capsys, inventory_cli, "assets", "--org", "999")
    assert code == 1
    assert out == ""
    assert "No organisation with id 999" in err


def test_assets_for_org_without_assets(
    capsys: pytest.CaptureFixture[str], session_factory: sessionmaker[Session]
) -> None:
    with session_factory() as session:
        session.add(
            Organisation(name="Empty", sector="s", town="Nhulunbuy", contact_email="a@b.example")
        )
        session.commit()
    _, out, _ = run(capsys, inventory_cli, "assets", "--org", "1")
    assert out.strip() == "Empty (Nhulunbuy): 0 assets"


def test_aliases_listing_and_filter(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(capsys, inventory_cli, "aliases")
    assert code == 0
    assert "No aliases loaded" in out
    run(capsys, seed, "--aliases-only")
    _, out, _ = run(capsys, inventory_cli, "aliases")
    assert "(any vendor)" in out
    _, out, _ = run(capsys, inventory_cli, "aliases", "--vendor", "VMware")
    assert "broadcom" in out  # aliases that resolve *to* VMware are included
    assert "fortios" not in out


def test_resolve(capsys: pytest.CaptureFixture[str]) -> None:
    run(capsys, seed, "--aliases-only")
    _, out, _ = run(capsys, inventory_cli, "resolve", "Fortinet", "FortiGate")
    assert out.strip() == "Fortinet / FortiGate  ->  fortinet / fortios  (product alias)"
    _, out, _ = run(capsys, inventory_cli, "resolve", "Trend Micro", "OfficeScan")
    assert "trend micro / officescan  (as written)" in out


def test_import_good_file(
    capsys: pytest.CaptureFixture[str], session_factory: sessionmaker[Session], tmp_path: Path
) -> None:
    path = tmp_path / "shop.toml"
    path.write_text(GOOD)
    code, out, _ = run(capsys, inventory_cli, "import", str(path))
    assert code == 0
    assert "organisations created: Darwin Dive Supplies" in out
    assert "assets: 1 added, 0 updated, 0 removed" in out
    _, out, _ = run(capsys, inventory_cli, "import", str(path))
    assert "organisations unchanged: Darwin Dive Supplies" in out


def test_import_bad_file_changes_nothing(
    capsys: pytest.CaptureFixture[str], session_factory: sessionmaker[Session], tmp_path: Path
) -> None:
    second = GOOD.replace("Darwin Dive Supplies", "Second").replace("shop@", "bad-email-")
    path = tmp_path / "bad.toml"
    path.write_text(GOOD + second)  # first organisation valid, second not
    code, out, err = run(capsys, inventory_cli, "import", str(path))
    assert code == 1
    assert out == ""
    assert "not imported, nothing was changed" in err
    assert "organisation[1].contact_email" in err
    assert org_count(session_factory) == 0
    with session_factory() as session:
        assert session.scalar(select(func.count()).select_from(Asset)) == 0


def test_unknown_command_exits_2() -> None:
    with pytest.raises(SystemExit) as excinfo:
        inventory_cli.main(["delete-everything"])
    assert excinfo.value.code == 2
