"""Splitting combined product names, finding the subject of a description, word checks."""

import doctest

import pytest

from app.inventory import normalise as normalise_module
from app.matching import products
from app.matching.products import MAX_PARTS, mentions, split_products, subject_clause


@pytest.mark.parametrize("module", [products, normalise_module])
def test_doctests(module: object) -> None:
    """The examples in the docstrings are correct (and stay that way)."""
    result = doctest.testmod(module)  # type: ignore[arg-type]
    assert result.failed == 0
    assert result.attempted > 0


@pytest.mark.parametrize(
    ("product", "parts"),
    [
        ("iOS, iPadOS, and macOS", ["iOS", "iPadOS", "macOS"]),
        ("iOS, macOS, watchOS", ["iOS", "macOS", "watchOS"]),
        ("FortiOS and FortiProxy", ["FortiOS", "FortiProxy"]),
        ("Acrobat and Reader, Flash Player", ["Acrobat", "Reader", "Flash Player"]),
        (
            "Apex One, OfficeScan and Worry-Free Business Security Agents",
            ["Apex One", "OfficeScan", "Worry-Free Business Security Agents"],
        ),
        ("Windows", []),
        ("Backup & Replication", []),  # "&" belongs to the name
        ("Multiple Products", []),
        ("Brandon Andrews Suite", []),  # "and" inside a word is not a separator
    ],
)
def test_split_products(product: str, parts: list[str]) -> None:
    assert split_products(product) == parts


def test_split_products_is_capped() -> None:
    assert len(split_products(", ".join(f"P{i}" for i in range(50)))) == MAX_PARTS


@pytest.mark.parametrize(
    ("description", "subject"),
    [
        (
            "Apple iOS, iPadOS, macOS, Safari, tvOS and watchOS 10.5 contain an improper "
            "authentication vulnerability.",
            "apple ios ipados macos safari tvos and watchos 10 5",
        ),
        ("Microsoft Word contains a remote code execution flaw.", "microsoft word"),
        ("Several Cisco devices have a hard-coded password.", "several cisco devices"),
        ("A flaw that lets attackers run code.", ""),  # no verb: match nothing
    ],
)
def test_subject_clause(description: str, subject: str) -> None:
    assert subject_clause(description) == subject


def test_subject_clause_only_reads_the_start() -> None:
    long = "x " * 2000 + "FortiOS contains a flaw"
    assert subject_clause(long) == ""


@pytest.mark.parametrize(
    ("text", "phrase", "expected"),
    [
        ("apple ios and ipados", "ios", True),
        ("apple ios and ipados", "ipados", True),
        ("dell bios update", "ios", False),
        ("acrobat and reader contain", "acrobat and reader", True),
        ("officescan", "office", False),
        ("office", "", False),
    ],
)
def test_mentions(text: str, phrase: str, expected: bool) -> None:
    assert mentions(text, phrase) is expected
