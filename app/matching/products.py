"""Read product names out of feed records. Pure functions, no I/O.

All text here is expected to be normalised already (app/inventory/normalise.py):
lowercase words separated by single spaces. That makes a whole-word check as simple
as looking for " phrase " inside " text ".
"""

import re

from app.inventory.normalise import normalise

MAX_PARTS = 20  # a defensive cap; the longest combined KEV name has 7 parts
MAX_SUBJECT_INPUT = 1000  # characters of a description searched for the subject

# "A, B, and C" / "A, B and C" / "A and B". Not "&": KEV uses it inside single names
# such as "Backup & Replication".
_PART_SEPARATOR = re.compile(r"\s*,\s*(?:and\s+)?|\s+and\s+", re.IGNORECASE)

# KEV descriptions follow "<products> contain(s) a ... vulnerability".
_SUBJECT_END = re.compile(r"\b(?:contains?|has|have|is|are)\b")


def split_products(product: str) -> list[str]:
    """Split a combined KEV product name into its parts; [] if it is a single name.

    >>> split_products("iOS, iPadOS, and macOS")
    ['iOS', 'iPadOS', 'macOS']
    >>> split_products("Apex One and OfficeScan")
    ['Apex One', 'OfficeScan']
    >>> split_products("Backup & Replication")
    []
    """
    parts = [part.strip() for part in _PART_SEPARATOR.split(product) if part.strip()]
    return parts[:MAX_PARTS] if len(parts) > 1 else []


def subject_clause(description: str) -> str:
    """The normalised words before "contain(s)/has/is" in a KEV description.

    For a "Multiple Products" entry this is the list of affected products. Returns ""
    when the sentence has no such verb, so nothing is matched on a guess.

    >>> subject_clause("FortiOS, FortiPAM, and FortiProxy contain a path traversal bug.")
    'fortios fortipam and fortiproxy'
    >>> subject_clause("Remote code execution via crafted packets.")
    ''
    """
    text = normalise(description[:MAX_SUBJECT_INPUT])
    end = _SUBJECT_END.search(text)
    return text[: end.start()].strip() if end else ""


def mentions(text: str, phrase: str) -> bool:
    """True if normalised `phrase` appears in normalised `text` as whole words.

    >>> mentions("apple ios and ipados", "ios")
    True
    >>> mentions("dell bios update", "ios")
    False
    """
    return bool(phrase) and f" {phrase} " in f" {text} "
