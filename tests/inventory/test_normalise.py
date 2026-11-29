"""normalise(): one comparable form for any vendor or product name."""

import pytest

from app.inventory.normalise import normalise


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Microsoft", "microsoft"),
        ("  Microsoft®  Office 365™ ", "microsoft office 365"),  # symbols, not "tm"
        ("Backup & Replication", "backup and replication"),
        ("Backup&Replication", "backup and replication"),
        ("PAN-OS", "pan os"),
        ("Apex One/OfficeScan", "apex one officescan"),  # punctuation splits words
        ("Ancillary Function Driver (afd.sys)", "ancillary function driver afd sys"),
        ("Windows COM+ Event System Service", "windows com event system service"),
        ("snake_case_name", "snake case name"),
        ("\uff26\uff4f\uff52\uff54\uff49\uff2f\uff33", "fortios"),  # full-width (NFKC)
        ("STRASSE", "strasse"),
        ("Straße", "strasse"),  # casefold, not just lower()
        ("Tab\tand\nnewline", "tab and newline"),
        ("™®", ""),
        ("", ""),
    ],
)
def test_normalise(raw: str, expected: str) -> None:
    assert normalise(raw) == expected


def test_office_and_officescan_stay_different() -> None:
    """The first false-positive trap: normalising must never merge these."""
    assert normalise("Office") != normalise("OfficeScan")
    assert normalise("Microsoft Office") != normalise("Trend Micro OfficeScan")


def test_is_idempotent() -> None:
    once = normalise("Cisco® Small Business RV340, RV345 & RV160 (VPN)")
    assert normalise(once) == once
