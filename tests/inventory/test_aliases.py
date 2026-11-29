"""AliasTable.resolve(): scoped aliases, prefix stripping, and false-positive traps."""

import pytest

from app.inventory import ALIAS_FILE
from app.inventory.aliases import AliasTable, CanonicalName, Via
from app.inventory.schemas import AliasFile, read_toml

TABLE = AliasTable(
    vendors={"msft": "microsoft", "ms": "microsoft"},
    products={
        ("microsoft", "m365"): ("microsoft", "office"),
        (None, "m365"): ("microsoft", "office"),
        ("fortinet", "fortigate"): ("fortinet", "fortios"),
        (None, "fortigate"): ("fortinet", "fortios"),
        ("synology", "nas"): ("synology", "diskstation manager dsm"),
        ("broadcom", "vmware vcenter"): ("vmware", "vcenter server"),
        (None, "screenconnect"): ("connectwise", "screenconnect"),
    },
)


@pytest.fixture(scope="module")
def bundled() -> AliasTable:
    """The real alias file shipped in app/data."""
    return read_toml(ALIAS_FILE, AliasFile).to_table()


def test_vendor_scoped_alias() -> None:
    assert TABLE.resolve("Microsoft", "M365") == CanonicalName(
        "microsoft", "office", Via.PRODUCT_ALIAS
    )


def test_vendor_alias_then_product_alias() -> None:
    assert TABLE.resolve("MSFT", "m365") == CanonicalName("microsoft", "office", Via.PRODUCT_ALIAS)


def test_any_vendor_alias_fixes_the_vendor() -> None:
    """M365 bought through a reseller is still Microsoft's product."""
    assert TABLE.resolve("Telstra", "M365") == CanonicalName(
        "microsoft", "office", Via.PRODUCT_ALIAS
    )


def test_alias_can_move_product_to_another_vendor() -> None:
    assert str(TABLE.resolve("Broadcom", "VMware vCenter")) == "vmware / vcenter server"


def test_vendor_prefix_is_stripped_before_second_lookup() -> None:
    assert TABLE.resolve("Synology", "Synology NAS").product == "diskstation manager dsm"


def test_vendor_prefix_stripped_even_without_alias() -> None:
    result = TABLE.resolve("Microsoft", "Microsoft Teams")
    assert result == CanonicalName("microsoft", "teams", Via.AS_WRITTEN)


def test_unknown_names_pass_through_normalised() -> None:
    assert TABLE.resolve("MYOB", "AccountRight") == CanonicalName(
        "myob", "accountright", Via.AS_WRITTEN
    )


def test_vendor_alias_only() -> None:
    assert TABLE.resolve("MS", "Teams") == CanonicalName("microsoft", "teams", Via.VENDOR_ALIAS)


def test_self_alias_is_reported_as_written() -> None:
    result = TABLE.resolve("ConnectWise", "ScreenConnect")
    assert result == CanonicalName("connectwise", "screenconnect", Via.AS_WRITTEN)


def test_scoped_alias_does_not_leak_to_other_vendors() -> None:
    assert TABLE.resolve("Netgear", "NAS") == CanonicalName("netgear", "nas", Via.AS_WRITTEN)


def test_empty_table_just_normalises() -> None:
    assert str(AliasTable().resolve(" Fortinet ", "FortiGate")) == "fortinet / fortigate"


# ---------------------------------------------------------------- the bundled alias file


@pytest.mark.parametrize(
    ("vendor", "product", "expected"),
    [
        # What businesses write
        ("Microsoft", "Microsoft 365", "microsoft / office"),
        ("Microsoft", "Office 2019", "microsoft / office"),
        ("Microsoft", "Windows 11", "microsoft / windows"),
        ("Fortinet", "FortiGate", "fortinet / fortios"),
        ("Synology", "Synology NAS", "synology / diskstation manager dsm"),
        ("QNAP", "QNAP NAS", "qnap / qts"),
        ("SonicWall", "TZ370", "sonicwall / sonicos"),
        ("Apple", "iPhone", "apple / ios"),
        ("Ubiquiti", "UniFi Dream Machine", "ubiquiti / unifi os"),
        ("Adobe", "Acrobat Reader", "adobe / acrobat and reader"),
        # What CISA KEV writes (real names from the catalogue)
        ("Microsoft", "Office", "microsoft / office"),
        ("Microsoft", "Win32k", "microsoft / windows"),
        ("Adobe", "Reader and Acrobat", "adobe / acrobat and reader"),
        ("Google", "Chromium V8", "google / chrome"),
        ("Broadcom", "VMware vCenter Server", "vmware / vcenter server"),
        ("Veeam", "Backup & Replication", "veeam / backup and replication"),
        ("QNAP", "Network Attached Storage (NAS)", "qnap / qts"),
        ("WordPress", "Core", "wordpress / wordpress"),
    ],
)
def test_bundled_aliases(bundled: AliasTable, vendor: str, product: str, expected: str) -> None:
    assert str(bundled.resolve(vendor, product)) == expected


@pytest.mark.parametrize(
    ("vendor", "product", "expected"),
    [
        # Office vs OfficeScan: Trend Micro products must never become Microsoft Office.
        ("Trend Micro", "OfficeScan", "trend micro / officescan"),
        ("Trend Micro", "Office", "trend micro / office"),
        ("Trend Micro", "Apex One and OfficeScan", "trend micro / apex one and officescan"),
        # Microsoft-run cloud services are not the self-hosted servers in KEV.
        ("Microsoft", "SharePoint Online", "microsoft / sharepoint online"),
        ("Microsoft", "Exchange Online", "microsoft / exchange online"),
        # Windows Server is not aliased to Windows (different roles, different exposure).
        ("Microsoft", "Windows Server 2022", "microsoft / windows server 2022"),
        # Edge is Chromium-based but is not Google Chrome.
        ("Microsoft", "Edge", "microsoft / edge"),
        # "NAS" means a different product for each vendor.
        ("Netgear", "NAS", "netgear / nas"),
    ],
)
def test_bundled_traps(bundled: AliasTable, vendor: str, product: str, expected: str) -> None:
    assert str(bundled.resolve(vendor, product)) == expected
