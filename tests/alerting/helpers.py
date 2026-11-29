"""Builders for alert content tests, plus a small reading-level calculator."""

import re
from datetime import UTC, datetime, timedelta
from itertools import count

from app.alerting.content import AffectedAsset, AlertCandidate, AlertThreat

_ids = count(1)
NOW = datetime(2026, 11, 30, tzinfo=UTC)


def asset(
    vendor: str = "Microsoft",
    product: str = "Windows 11",
    *,
    asset_id: int | None = None,
    version: str | None = None,
    category: str | None = "os",
    canonical_vendor: str | None = None,
) -> AffectedAsset:
    return AffectedAsset(
        id=asset_id or next(_ids), vendor=vendor, product=product, version=version,
        category=category, canonical_vendor=canonical_vendor or vendor.lower(),
    )  # fmt: skip


def threat(
    title: str = "Microsoft Windows Privilege Escalation Vulnerability",
    *,
    threat_id: int | None = None,
    source: str = "cisa_kev",
    vendor: str | None = "Microsoft",
    product: str | None = "Windows",
    ransomware: bool = False,
    days_ago: int = 3,
    required_action: str | None = "Apply updates per vendor instructions.",
    notes: str | None = "https://msrc.microsoft.com/update-guide/x",
    description: str = "Microsoft Windows contains a privilege escalation vulnerability.",
) -> AlertThreat:
    n = threat_id or next(_ids)
    return AlertThreat(
        id=n, source=source, external_id=f"CVE-2026-{n:05d}", title=title,
        description=description, vendor=vendor, product=product,
        required_action=required_action, notes=notes,
        reference_url=f"https://nvd.nist.gov/vuln/detail/CVE-2026-{n:05d}",
        ransomware=ransomware, published_at=NOW - timedelta(days=days_ago),
    )  # fmt: skip


def candidate(a: AffectedAsset | None = None, t: AlertThreat | None = None, score: int = 70):
    return AlertCandidate(a or asset(), t or threat(), score)


# ------------------------------------------------------------------ reading level


def syllables(word: str) -> int:
    """A rough English syllable count: groups of vowels, minus a silent final "e"."""
    word = word.lower()
    groups = len(re.findall(r"[aeiouy]+", word))
    if word.endswith("e") and not word.endswith(("le", "ee")) and groups > 1:
        groups -= 1
    return max(1, groups)


def reading_grade(text: str) -> float:
    """Flesch-Kincaid grade level: roughly the school year needed to read the text."""
    sentences = max(1, len(re.findall(r"[.!?]+(?:\s|$)", text)))
    words = re.findall(r"[A-Za-z][A-Za-z'-]*", text)
    syllable_count = sum(syllables(w) for w in words)
    return 0.39 * len(words) / sentences + 11.8 * syllable_count / len(words) - 15.59
