"""Inventory and alias file validation: every problem is caught before the database."""

from pathlib import Path
from textwrap import dedent

import pytest

from app.inventory import ALIAS_FILE, DEMO_FILE
from app.inventory.schemas import (
    MAX_FILE_BYTES,
    AliasFile,
    InventoryFile,
    InventoryFileError,
    read_toml,
)

VALID_ORG = """
[[organisation]]
name = "Test Pty Ltd"
sector = "Retail"
town = "Palmerston"
contact_email = "owner@test-pty.example"
"""


def write(tmp_path: Path, text: str, name: str = "file.toml") -> Path:
    path = tmp_path / name
    path.write_text(dedent(text), encoding="utf-8")
    return path


def problems(path: Path, model: type = InventoryFile) -> list[str]:
    with pytest.raises(InventoryFileError) as excinfo:
        read_toml(path, model)
    return excinfo.value.problems


# ---------------------------------------------------------------- bundled files


def test_bundled_demo_file_is_valid() -> None:
    inventory = read_toml(DEMO_FILE, InventoryFile)
    names = [o.name for o in inventory.organisations]
    assert names == ["Top End Ledger Co.", "Katherine River Trails", "Red Centre Community Hub"]
    assert [o.town for o in inventory.organisations] == ["Darwin", "Katherine", "Alice Springs"]
    assert all(o.demo for o in inventory.organisations)
    assert all(str(o.contact_email).endswith(".example") for o in inventory.organisations)


def test_bundled_alias_file_is_valid() -> None:
    table = read_toml(ALIAS_FILE, AliasFile).to_table()
    assert table.vendors["msft"] == "microsoft"
    assert len(table.products) > 100


# ---------------------------------------------------------------- inventory files


def test_minimal_organisation(tmp_path: Path) -> None:
    org = read_toml(write(tmp_path, VALID_ORG), InventoryFile).organisations[0]
    assert org.demo is False
    assert org.assets == []


def test_numeric_version_becomes_text(tmp_path: Path) -> None:
    text = VALID_ORG + '[[organisation.asset]]\nvendor = "Apple"\nproduct = "iOS"\nversion = 17\n'
    asset = read_toml(write(tmp_path, text), InventoryFile).organisations[0].assets[0]
    assert asset.version == "17"
    assert asset.category is None


def test_whitespace_is_trimmed(tmp_path: Path) -> None:
    text = VALID_ORG.replace('"Retail"', '"  Retail  "')
    assert read_toml(write(tmp_path, text), InventoryFile).organisations[0].sector == "Retail"


@pytest.mark.parametrize(
    ("change", "expected"),
    [
        (('"owner@test-pty.example"', '"not-an-email"'), "contact_email"),
        (('"owner@test-pty.example"', '"owner@test.invalid"'), "special-use or reserved"),
        (('name = "Test Pty Ltd"', 'name = ""'), "organisation[0].name"),
        (('town = "Palmerston"', 'twon = "Palmerston"'), "twon: Extra inputs are not permitted"),
        (('town = "Palmerston"', ""), "organisation[0].town: Field required"),
    ],
)
def test_invalid_organisation(tmp_path: Path, change: tuple[str, str], expected: str) -> None:
    found = problems(write(tmp_path, VALID_ORG.replace(*change)))
    assert any(expected in p for p in found), found


@pytest.mark.parametrize(
    ("asset", "expected"),
    [
        ('vendor = "Microsoft"\nproduct = ""', "asset[0].product"),
        ('vendor = "Microsoft"\nproduct = "!!!"', "at least one letter or digit"),
        ('vendor = "Microsoft"', "asset[0].product: Field required"),
        ('vendor = "Microsoft"\nproduct = "Office"\ncategory = "spreadsheet"', "category"),
        ('vendor = "Micro\\u001b[31msoft"\nproduct = "Office"', "control characters"),
        ('vendor = "Microsoft"\nproduct = "Office"\ncolour = "blue"', "colour"),
    ],
)
def test_invalid_asset(tmp_path: Path, asset: str, expected: str) -> None:
    found = problems(write(tmp_path, VALID_ORG + "[[organisation.asset]]\n" + asset + "\n"))
    assert any(expected in p for p in found), found


def test_duplicate_asset_ignoring_case(tmp_path: Path) -> None:
    asset = '[[organisation.asset]]\nvendor = "{v}"\nproduct = "Office"\n'
    text = VALID_ORG + asset.format(v="Microsoft") + asset.format(v="MICROSOFT")
    assert any("asset listed twice" in p for p in problems(write(tmp_path, text)))


def test_same_product_different_versions_is_fine(tmp_path: Path) -> None:
    asset = '[[organisation.asset]]\nvendor = "Microsoft"\nproduct = "Windows"\nversion = "{v}"\n'
    text = VALID_ORG + asset.format(v="10") + asset.format(v="11")
    assert len(read_toml(write(tmp_path, text), InventoryFile).organisations[0].assets) == 2


def test_duplicate_organisation_ignoring_case(tmp_path: Path) -> None:
    text = VALID_ORG + VALID_ORG.replace("Test Pty Ltd", "TEST PTY LTD")
    assert any("organisation listed twice" in p for p in problems(write(tmp_path, text)))


def test_empty_file(tmp_path: Path) -> None:
    assert problems(write(tmp_path, "")) == ["organisation: Field required"]


def test_every_problem_is_reported(tmp_path: Path) -> None:
    text = VALID_ORG.replace("owner@test-pty.example", "nope") + VALID_ORG.replace(
        'sector = "Retail"', 'sector = ""'
    ).replace("Test Pty Ltd", "Other")
    found = problems(write(tmp_path, text))
    assert len(found) == 2
    assert found[0].startswith("organisation[0].contact_email")
    assert found[1].startswith("organisation[1].sector")


# ---------------------------------------------------------------- reading files


def test_missing_file(tmp_path: Path) -> None:
    assert problems(tmp_path / "nope.toml")[0].startswith("cannot read file")


def test_not_toml(tmp_path: Path) -> None:
    assert problems(write(tmp_path, "this is = = not toml"))[0].startswith("not valid TOML")


def test_not_utf8(tmp_path: Path) -> None:
    path = tmp_path / "latin1.toml"
    path.write_bytes(b'name = "Caf\xe9"')
    assert problems(path) == ["file is not UTF-8 text"]


def test_too_large(tmp_path: Path) -> None:
    path = tmp_path / "big.toml"
    path.write_bytes(b"#" * (MAX_FILE_BYTES + 1))
    assert "larger than" in problems(path)[0]


def test_error_carries_path(tmp_path: Path) -> None:
    path = write(tmp_path, "")
    with pytest.raises(InventoryFileError) as excinfo:
        read_toml(path, InventoryFile)
    assert excinfo.value.path == str(path)
    assert "1 problem(s)" in str(excinfo.value)


# ---------------------------------------------------------------- alias files


def alias_problems(tmp_path: Path, text: str) -> list[str]:
    return problems(write(tmp_path, text), AliasFile)


def test_alias_rows_are_normalised_and_sorted(tmp_path: Path) -> None:
    text = """
    [[vendor]]
    canonical = "Microsoft"
    aliases = ["MSFT", "Microsoft", "MS"]

    [[product]]
    vendor = "Microsoft"
    canonical = "Office"
    aliases = ["M365", "Office 365"]

    [[product]]
    canonical_vendor = "Microsoft"
    canonical = "Office"
    aliases = ["M365"]
    """
    vendors, products = read_toml(write(tmp_path, text), AliasFile).rows()
    assert vendors == [
        {"alias": "ms", "vendor": "microsoft"},
        {"alias": "msft", "vendor": "microsoft"},  # "Microsoft" -> itself is skipped
    ]
    assert [(p["vendor"], p["alias"]) for p in products] == [
        (None, "m365"),
        ("microsoft", "m365"),
        ("microsoft", "office 365"),
    ]
    assert {(p["canonical_vendor"], p["canonical_product"]) for p in products} == {
        ("microsoft", "office")
    }


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            '[[product]]\ncanonical = "Office"\naliases = ["M365"]',
            "any-vendor alias needs canonical_vendor",
        ),
        (
            '[[vendor]]\ncanonical = "Microsoft"\naliases = ["MS"]\n'
            '[[vendor]]\ncanonical = "Morgan Stanley"\naliases = ["MS"]',
            "points to two vendors",
        ),
        (
            '[[vendor]]\ncanonical = "Microsoft"\naliases = ["MS"]\n'
            '[[vendor]]\ncanonical = "MS"\naliases = ["Emm Ess"]',
            "is itself a canonical vendor",
        ),
        (
            '[[vendor]]\ncanonical = "Microsoft"\naliases = ["MSFT"]\n'
            '[[product]]\nvendor = "MSFT"\ncanonical = "Office"\naliases = ["M365"]',
            "use the canonical vendor name",
        ),
        (
            '[[product]]\nvendor = "Microsoft"\ncanonical = "Office"\naliases = ["M365"]\n'
            '[[product]]\nvendor = "Microsoft"\ncanonical = "Teams"\naliases = ["m365"]',
            "is ambiguous",
        ),
        ('[[vendor]]\ncanonical = "Microsoft"\naliases = []', "aliases"),
    ],
)
def test_invalid_alias_file(tmp_path: Path, text: str, expected: str) -> None:
    found = alias_problems(tmp_path, text)
    assert any(expected in p for p in found), found


def test_repeating_the_same_alias_is_harmless(tmp_path: Path) -> None:
    text = '[[product]]\nvendor = "Microsoft"\ncanonical = "Office"\naliases = ["M365", "m365"]'
    _, products = read_toml(write(tmp_path, text), AliasFile).rows()
    assert len(products) == 1
