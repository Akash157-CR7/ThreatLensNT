"""Turn a vendor or product name into a simple, comparable form.

The same function is applied to what a business types ("Microsoft® 365") and to
what a feed publishes ("Microsoft", "Office"), so both sides meet in the middle.
"""

import re
import unicodedata

# Trademark-style symbols are removed *before* Unicode normalisation, because NFKC
# would otherwise turn "™" into the letters "TM".
_SYMBOLS = re.compile(r"[™®©℠]")  # ™ ® © ℠
# Anything that is not a letter, digit or whitespace becomes a space, so
# "Apex One/OfficeScan" -> "apex one officescan" rather than "apex oneofficescan".
_PUNCTUATION = re.compile(r"[^\w\s]|_")


def normalise(text: str) -> str:
    """Return `text` lower-cased, with symbols and punctuation removed and spaces tidied.

    >>> normalise("  Microsoft® Office 365™ ")
    'microsoft office 365'
    >>> normalise("Backup & Replication")
    'backup and replication'
    >>> normalise("PAN-OS")
    'pan os'
    """
    text = _SYMBOLS.sub("", text)
    text = unicodedata.normalize("NFKC", text).casefold()
    text = text.replace("&", " and ")
    text = _PUNCTUATION.sub(" ", text)
    return " ".join(text.split())
