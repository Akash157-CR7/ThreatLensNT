"""Find ATT&CK techniques for malware family names from ThreatFox.

Names are compared exactly after normalising (lowercase, punctuation removed), against
each ATT&CK entry's name and aliases. There is no fuzzy matching here: a wrong
technique list is worse than none.
"""

from collections.abc import Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.inventory.normalise import normalise
from app.models import AttackSoftware

MAX_TECHNIQUES = 8  # per family, to keep the page readable


def techniques_for(db: Session, families: Sequence[str]) -> dict[str, AttackSoftware]:
    """family name -> its ATT&CK entry (with techniques), for the names that have one."""
    if not families:
        return {}
    by_name: dict[str, AttackSoftware] = {}
    for software in db.scalars(
        select(AttackSoftware).options(selectinload(AttackSoftware.techniques))
    ):
        for name in (software.name, *software.aliases):
            by_name.setdefault(normalise(name), software)
    return {family: found for family in families
            if (found := by_name.get(normalise(family))) is not None}  # fmt: skip
