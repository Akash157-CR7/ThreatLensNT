"""Turn matched (asset, threat) pairs into the content of one email. Pure, no I/O.

Every entry answers the four questions from the project brief:
what is happening, does it affect you, what should you do (1-3 steps), and by when.
"""

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import date, datetime

from app.alerting.plain import (
    GENERIC_FLAW,
    RANSOMWARE_NOTE,
    action_steps,
    classify_action,
    deadline_text,
    flaw_meaning,
    join_names,
    product_label,
    vendor_link,
)
from app.inventory.normalise import normalise
from app.matching.score import Band, band
from app.models import AlertKind, FeedSource

MAX_ENTRIES = 10  # entries shown in full; the rest are counted (and on the dashboard)
SUBJECT_LIMIT = 300  # alerts.subject column size

KEV_CREDIT = "CISA Known Exploited Vulnerabilities catalogue (CC0, public domain)"
ASD_CREDIT = "Source: ASD's ACSC, cyber.gov.au. © Commonwealth of Australia, CC BY 4.0."


@dataclass(frozen=True)
class AffectedAsset:
    """An asset as the business described it, plus its canonical vendor for wording."""

    id: int
    vendor: str
    product: str
    version: str | None
    category: str | None
    canonical_vendor: str  # e.g. "microsoft" for "MSFT"

    @property
    def label(self) -> str:
        name = product_label(self.vendor, self.product)
        return f"{name} (version {self.version})" if self.version else name


@dataclass(frozen=True)
class AlertThreat:
    """The parts of a threat an email needs."""

    id: int
    source: str
    external_id: str
    title: str
    description: str
    vendor: str | None
    product: str | None
    required_action: str | None
    notes: str | None
    reference_url: str | None
    ransomware: bool
    published_at: datetime | None


@dataclass(frozen=True)
class AlertCandidate:
    """One matched (asset, threat) pair waiting to be alerted."""

    asset: AffectedAsset
    threat: AlertThreat
    score: int


@dataclass(frozen=True)
class Detail:
    """The original, technical description of one threat, for an IT provider."""

    identifier: str  # CVE ID, or "ASD alert"
    title: str
    description: str
    vendor_url: str | None
    reference_url: str | None


@dataclass(frozen=True)
class Entry:
    """One section of an email: the four answers, plus the technical details."""

    heading: str
    what: str
    ransomware_note: str | None
    affects: list[str]
    steps: list[str]
    deadline: str
    score: int
    band: Band
    details: list[Detail]
    sources: frozenset[str]


@dataclass(frozen=True)
class AlertContent:
    """Everything a template needs to render one email."""

    kind: AlertKind
    organisation: str
    subject: str
    intro: str
    entries: list[Entry]  # the ones shown in full
    hidden: int  # entries covered by this email but not shown in full
    hidden_unit: str  # "issues" or "products"
    total: int  # distinct threats covered
    band_counts: dict[Band, int] = field(default_factory=dict)
    credits: list[str] = field(default_factory=list)

    @property
    def band_summary(self) -> str:
        """e.g. "3 critical, 105 high and 287 medium"."""
        return join_names([f"{n} {b}" for b, n in self.band_counts.items() if n])


MAX_DETAILS = 3  # technical details listed per product in the first summary


def _is_kev(threat: AlertThreat) -> bool:
    return threat.source == FeedSource.CISA_KEV and bool(threat.vendor and threat.product)


def threat_name(threat: AlertThreat) -> str:
    """How an email names the product a threat is about."""
    if not (_is_kev(threat) and threat.vendor and threat.product):
        return threat.title
    if normalise(threat.product) == "multiple products":
        return f"several {threat.vendor} products"
    return product_label(threat.vendor, threat.product)


def detail(threat: AlertThreat) -> Detail:
    return Detail(
        identifier=threat.external_id if _is_kev(threat) else "ASD alert",
        title=threat.title,
        description=threat.description,
        vendor_url=vendor_link(threat.notes),
        reference_url=threat.reference_url,
    )


def _urgency(candidates: Sequence[AlertCandidate]) -> tuple[int, float, int]:
    """Sort key: highest score first, then newest, then by id (stable output)."""
    top = max(candidates, key=lambda c: c.score)
    published = top.threat.published_at
    return (-top.score, -(published.timestamp() if published else 0), top.threat.id)


def _steps(top: AlertCandidate, product: str) -> list[str]:
    return action_steps(
        classify_action(top.threat.required_action),
        vendor=top.asset.canonical_vendor,
        category=top.asset.category,
        product=product,
        has_vendor_link=vendor_link(top.threat.notes) is not None,
        ransomware=top.threat.ransomware,
    )


def threat_entry(candidates: Sequence[AlertCandidate], today: date) -> Entry:
    """One section for one threat (immediate alerts and digests).

    `candidates` all share the threat; there is one per affected asset, so a flaw in
    Windows that hits both Windows 10 and Windows 11 is one section, not two.
    """
    top = min(candidates, key=lambda c: _urgency([c]))
    threat = top.threat
    if _is_kev(threat):
        what = (
            f"Attackers are already using a security flaw in {threat_name(threat)}. "
            f"The flaw {flaw_meaning(threat.title)}."
        )
    else:
        what = (
            "The Australian Signals Directorate (ASD), the government's cyber security "
            f'agency, has published a warning: "{threat.title}".'
        )
    products = join_names(sorted({product_label(c.asset.vendor, c.asset.product)
                                  for c in candidates}))  # fmt: skip
    risk = band(top.score)
    return Entry(
        heading=threat_name(threat),
        what=what,
        ransomware_note=RANSOMWARE_NOTE if threat.ransomware else None,
        affects=sorted({c.asset.label for c in candidates}),
        steps=_steps(top, products),
        deadline=deadline_text(risk, today),
        score=top.score,
        band=risk,
        details=[detail(threat)],
        sources=frozenset({KEV_CREDIT if _is_kev(threat) else ASD_CREDIT}),
    )


def product_entry(candidates: Sequence[AlertCandidate], today: date) -> Entry:
    """One section for one asset and all its threats (the first summary).

    The fix is the same for every flaw in a product ("update Windows"), so one section
    per product is shorter and clearer than a list of 224 Windows flaws.
    """
    ordered = sorted(candidates, key=lambda c: _urgency([c]))
    top = ordered[0]
    count = len(ordered)
    name = product_label(top.asset.vendor, top.asset.product)
    flaws = "a security flaw" if count == 1 else f"{count} security flaws"
    meaning = flaw_meaning(top.threat.title) if _is_kev(top.threat) else GENERIC_FLAW
    lead = "It" if count == 1 else "The most serious one"
    ransomware = sum(c.threat.ransomware for c in ordered)
    note = None
    if ransomware:
        which = "this flaw" if count == 1 else f"{ransomware} of these flaws"
        note = (
            f"Ransomware gangs are known to use {which}. Ransomware locks up your files "
            "and demands money to unlock them."
        )
    risk = band(top.score)
    return Entry(
        heading=name,
        what=f"Attackers are known to use {flaws} in {name}. {lead} {meaning}.",
        ransomware_note=note,
        affects=[top.asset.label],
        steps=_steps(top, name),
        deadline=deadline_text(risk, today),
        score=top.score,
        band=risk,
        details=[detail(c.threat) for c in ordered[:MAX_DETAILS]],
        sources=frozenset(KEV_CREDIT if _is_kev(c.threat) else ASD_CREDIT for c in ordered),
    )


def _group(candidates: Sequence[AlertCandidate], key: str) -> list[list[AlertCandidate]]:
    groups: dict[int, list[AlertCandidate]] = defaultdict(list)
    for c in candidates:
        groups[c.threat.id if key == "threat" else c.asset.id].append(c)
    return sorted(groups.values(), key=_urgency)


def _issues(count: int) -> str:
    return "issue" if count == 1 else "issues"


def build_content(
    kind: AlertKind,
    organisation: str,
    candidates: Sequence[AlertCandidate],
    today: date,
    asset_count: int = 0,
) -> AlertContent:
    """The whole email: subject, introduction, entries and credits."""
    by_threat = _group(candidates, "threat")
    total = len(by_threat)
    counts = {b: sum(band(max(c.score for c in g)) is b for g in by_threat) for b in Band}
    if kind is AlertKind.FIRST:
        entries = [product_entry(group, today) for group in _group(candidates, "asset")]
        unit = "products"
    else:
        entries = [threat_entry(group, today) for group in by_threat]
        unit = "issues"
    shown = entries[:MAX_ENTRIES]

    if kind is AlertKind.FIRST:
        subject = f"ThreatLens NT is now watching {organisation}: {total} known issues to check"
        intro = (
            f"ThreatLens NT now watches the {asset_count} products you told us about. "
            f"We checked them against the list of security flaws that attackers are known "
            f"to use, and found {total} that affect your products. That sounds like a lot, "
            "but most are old flaws that your updates have probably fixed already. Below "
            "they are grouped by product, most urgent first. From now on, we will only "
            "email you about new problems."
        )
    elif kind is AlertKind.IMMEDIATE:
        subject = f"Action needed: {total} urgent security {_issues(total)} for {organisation}"
        intro = (
            f"We found {total} new security {_issues(total)} that affect your business and "
            "need action soon. Please read the steps below, or forward this email to the "
            "person who looks after your computers."
        )
    else:
        subject = f"Weekly security summary for {organisation}: {total} {_issues(total)} to fix"
        intro = (
            f"Here are this week's {total} new security {_issues(total)} for your business. "
            "None of them is urgent, but each one should be fixed by the date shown."
        )

    sources = set().union(*(e.sources for e in entries))
    credits = [credit for credit in (KEV_CREDIT, ASD_CREDIT) if credit in sources]
    return AlertContent(
        kind=kind,
        organisation=organisation,
        subject=subject[:SUBJECT_LIMIT],
        intro=intro,
        entries=shown,
        hidden=len(entries) - len(shown),
        hidden_unit=unit,
        total=total,
        band_counts=counts,
        credits=credits,
    )
