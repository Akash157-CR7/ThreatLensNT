"""Decide which threats are about which assets. Pure: no database, no network.

Each asset is compared with every threat in up to five ways, strongest first
(docs/MATCHING.md explains each one with examples):

| method      | rule                                                         | confidence |
|-------------|--------------------------------------------------------------|------------|
| exact       | canonical vendor and product are identical                   | 1.00       |
| component   | one part of a combined KEV name ("iOS and iPadOS") is        | 1.00       |
| description | a KEV "Multiple Products" entry from the same vendor names   | 0.95       |
|             | the product before "contain(s)"                              |            |
| fuzzy       | rapidfuzz similarity of product names, same vendor only      | similarity |
| text        | an ASD alert/advisory mentions both vendor and product       | 0.85       |

Only the strongest result per (asset, threat) pair is kept, and `Thresholds` turns
its confidence into "matched", "needs review" or nothing.

Two deliberate limits that keep false positives down:
- Vendors are never fuzzy-matched, so Cisco IOS can't match Apple iOS.
- Fuzzy matching uses plain `fuzz.ratio`, never `partial_ratio`: partial_ratio would
  score "office" inside "officescan" as 100.
"""

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime

from rapidfuzz import fuzz, process

from app.inventory.aliases import AliasTable, CanonicalName
from app.inventory.normalise import normalise
from app.matching.products import mentions, split_products, subject_clause
from app.models.match import MatchMethod, MatchStatus

DESCRIPTION_CONFIDENCE = 0.95
TEXT_CONFIDENCE = 0.85
MIN_NAME_LENGTH = 3  # shorter names ("ie", "os", "ms") are too common to search text for
MULTIPLE_PRODUCTS = "multiple products"
MAX_TEXT = 20_000  # characters of an alert searched for mentions


@dataclass(frozen=True)
class Thresholds:
    """Confidence cut-offs: below `minimum` no match; `automatic` or above, matched."""

    minimum: float = 0.85
    automatic: float = 0.95

    def __post_init__(self) -> None:
        if not 0 < self.minimum <= self.automatic <= 1:
            raise ValueError("thresholds must satisfy 0 < minimum <= automatic <= 1")

    def status(self, confidence: float) -> MatchStatus | None:
        """The status a confidence earns, or None if it is too low to keep."""
        if confidence >= self.automatic:
            return MatchStatus.MATCHED
        if confidence >= self.minimum:
            return MatchStatus.NEEDS_REVIEW
        return None


@dataclass(frozen=True)
class AssetInput:
    """What the engine needs to know about an asset, as the business wrote it."""

    id: int
    organisation_id: int
    vendor: str
    product: str
    version: str | None = None


@dataclass(frozen=True)
class ThreatInput:
    """What the engine (and the risk score) needs to know about a threat."""

    id: int
    source: str
    external_id: str
    title: str
    description: str
    vendor: str | None = None
    product: str | None = None
    ransomware: bool = False
    published_at: datetime | None = None
    severity: str | None = None


@dataclass(frozen=True)
class Candidate:
    """One possible match, before it is scored or saved."""

    asset_id: int
    threat_id: int
    method: MatchMethod
    confidence: float
    reason: str  # plain English, shown to people


@dataclass
class _Index:
    """Threats arranged for fast lookup, built once per run."""

    # (vendor, product) -> [(threat id, method, reason)] for exact and component matches
    by_name: dict[tuple[str, str], list[tuple[int, MatchMethod, str]]] = field(
        default_factory=lambda: defaultdict(list)
    )
    # vendor -> {(threat id, normalised subject clause)} for "Multiple Products" entries
    multiple: dict[str, list[tuple[int, str]]] = field(default_factory=lambda: defaultdict(list))
    # [(threat id, normalised title + description)] for items without vendor/product
    text: list[tuple[int, str]] = field(default_factory=list)

    def fuzzy_choices(self) -> dict[str, list[str]]:
        """vendor -> distinct product names, the pool fuzzy matching chooses from."""
        choices: dict[str, set[str]] = defaultdict(set)
        for vendor, product in self.by_name:
            if len(product) >= MIN_NAME_LENGTH:
                choices[vendor].add(product)
        return {vendor: sorted(names) for vendor, names in choices.items()}


class Matcher:
    """Matches assets against a fixed set of threats, using one alias table."""

    def __init__(
        self, threats: Iterable[ThreatInput], aliases: AliasTable, thresholds: Thresholds
    ) -> None:
        self.aliases = aliases
        self.thresholds = thresholds
        self.threats = {threat.id: threat for threat in threats}
        self._index = _Index()
        for threat in self.threats.values():
            self._add(threat)
        self._fuzzy_choices = self._index.fuzzy_choices()
        self._alias_names = _names_by_canonical(aliases)

    def _add(self, threat: ThreatInput) -> None:
        if threat.vendor is None or threat.product is None:
            text = normalise(f"{threat.title} {threat.description}"[:MAX_TEXT])
            self._index.text.append((threat.id, text))
            return
        whole = self.aliases.resolve(threat.vendor, threat.product)
        if whole.product == MULTIPLE_PRODUCTS:
            subject = subject_clause(threat.description)
            if subject:
                self._index.multiple[whole.vendor].append((threat.id, subject))
            return
        self._index.by_name[whole.vendor, whole.product].append(
            (threat.id, MatchMethod.EXACT, f"the threat names {whole}")
        )
        seen = {(whole.vendor, whole.product)}
        for part in split_products(threat.product):
            name = self.aliases.resolve(threat.vendor, part)
            key = (name.vendor, name.product)
            if key not in seen and name.product:
                seen.add(key)
                reason = f"{name} is one of '{threat.product}'"
                self._index.by_name[key].append((threat.id, MatchMethod.COMPONENT, reason))

    def match(self, assets: Iterable[AssetInput]) -> list[Candidate]:
        """Every match that clears the minimum confidence, for all the given assets."""
        return [candidate for asset in assets for candidate in self.match_asset(asset)]

    def match_asset(self, asset: AssetInput) -> list[Candidate]:
        """The best match per threat for one asset."""
        canonical = self.aliases.resolve(asset.vendor, asset.product)
        best: dict[int, Candidate] = {}

        def offer(threat_id: int, method: MatchMethod, confidence: float, reason: str) -> None:
            current = best.get(threat_id)
            if current is None or confidence > current.confidence:
                best[threat_id] = Candidate(asset.id, threat_id, method, confidence, reason)

        for threat_id, method, reason in self._index.by_name.get(
            (canonical.vendor, canonical.product), []
        ):
            offer(threat_id, method, 1.0, reason)

        names = self._search_names(asset, canonical)
        for threat_id, subject in self._index.multiple.get(canonical.vendor, []):
            if hit := next((n for n in names if mentions(subject, n)), None):
                reason = f"'{hit}' is listed among the affected {canonical.vendor} products"
                offer(threat_id, MatchMethod.DESCRIPTION, DESCRIPTION_CONFIDENCE, reason)

        for choice, similarity, _ in process.extract(
            canonical.product,
            self._fuzzy_choices.get(canonical.vendor, []),
            scorer=fuzz.ratio,
            score_cutoff=self.thresholds.minimum * 100,
            limit=None,
        ):
            if choice == canonical.product:
                continue  # already an exact match
            confidence = round(similarity / 100, 3)
            reason = f"'{canonical.product}' is {similarity:.0f}% similar to '{choice}'"
            for threat_id, _method, _ in self._index.by_name[canonical.vendor, choice]:
                offer(threat_id, MatchMethod.FUZZY, confidence, reason)

        vendors = self._vendor_names(canonical.vendor)
        for threat_id, text in self._index.text:
            vendor = next((v for v in vendors if mentions(text, v)), None)
            product = next((n for n in names if mentions(text, n)), None) if vendor else None
            if vendor and product:
                reason = f"the text mentions '{vendor}' and '{product}'"
                offer(threat_id, MatchMethod.TEXT, TEXT_CONFIDENCE, reason)

        return [c for c in best.values() if self.thresholds.status(c.confidence) is not None]

    def _search_names(self, asset: AssetInput, canonical: CanonicalName) -> list[str]:
        """Names to look for in text: canonical, as written, and every alias of it.

        Longest first, so the reason quotes the most specific name found.
        """
        written = normalise(asset.product)
        names = {
            canonical.product,
            written,
            written.removeprefix(f"{canonical.vendor} "),
            *self._alias_names.get((canonical.vendor, canonical.product), ()),
        }
        return sorted((n for n in names if len(n) >= MIN_NAME_LENGTH), key=lambda n: (-len(n), n))

    def _vendor_names(self, vendor: str) -> list[str]:
        """The canonical vendor plus its aliases ("checkpoint"), longest first.

        Names under 3 characters ("ms", "hp") are skipped: they are ordinary words or
        units in alert text ("100 ms").
        """
        names = {vendor, *(a for a, v in self.aliases.vendors.items() if v == vendor)}
        return sorted((n for n in names if len(n) >= MIN_NAME_LENGTH), key=lambda n: (-len(n), n))


def _names_by_canonical(aliases: AliasTable) -> dict[tuple[str, str], set[str]]:
    """Reverse the product alias table: canonical name -> every alias that leads to it."""
    names: dict[tuple[str, str], set[str]] = defaultdict(set)
    for (_scope, alias), canonical in aliases.products.items():
        names[canonical].add(alias)
    return names
