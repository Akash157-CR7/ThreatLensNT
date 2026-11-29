"""The matching engine, using the real alias file. Includes false-positive traps."""

from collections.abc import Iterator
from itertools import count

import pytest

from app.inventory import ALIAS_FILE
from app.inventory.aliases import AliasTable
from app.inventory.schemas import AliasFile, read_toml
from app.matching.engine import (
    DESCRIPTION_CONFIDENCE,
    TEXT_CONFIDENCE,
    AssetInput,
    Candidate,
    Matcher,
    ThreatInput,
    Thresholds,
)
from app.models import MatchMethod, MatchStatus

_ids: Iterator[int] = count(1)


@pytest.fixture(scope="module")
def aliases() -> AliasTable:
    return read_toml(ALIAS_FILE, AliasFile).to_table()


def kev(vendor: str, product: str, description: str = "A flaw.") -> ThreatInput:
    n = next(_ids)
    return ThreatInput(
        id=n, source="cisa_kev", external_id=f"CVE-2026-{n:05d}", title=f"{vendor} {product}",
        description=description, vendor=vendor, product=product,
    )  # fmt: skip


def asd(title: str, description: str = "") -> ThreatInput:
    n = next(_ids)
    return ThreatInput(
        id=n, source="asd_acsc", external_id=f"https://www.cyber.gov.au/a/{n}",
        title=title, description=description,
    )  # fmt: skip


def asset(vendor: str, product: str, asset_id: int = 1) -> AssetInput:
    return AssetInput(id=asset_id, organisation_id=1, vendor=vendor, product=product)


def match_one(
    aliases: AliasTable, item: AssetInput, threat: ThreatInput, thresholds: Thresholds | None = None
) -> Candidate | None:
    found = Matcher([threat], aliases, thresholds or Thresholds()).match([item])
    assert len(found) <= 1
    return found[0] if found else None


# ------------------------------------------------------------------ the five methods


def test_exact_match_through_aliases(aliases: AliasTable) -> None:
    found = match_one(aliases, asset("Microsoft", "Microsoft 365"), kev("Microsoft", "Office"))
    assert found is not None
    assert (found.method, found.confidence) == (MatchMethod.EXACT, 1.0)
    assert found.reason == "the threat names microsoft / office"


def test_kev_component_spelling_is_aliased_too(aliases: AliasTable) -> None:
    """KEV's "Win32k" is a Windows component; the alias file maps it to Windows."""
    found = match_one(aliases, asset("Microsoft", "Windows 11"), kev("Microsoft", "Win32k"))
    assert found is not None and found.method is MatchMethod.EXACT


def test_component_of_a_combined_name(aliases: AliasTable) -> None:
    found = match_one(aliases, asset("Apple", "iPad"), kev("Apple", "iOS and iPadOS"))
    assert found is not None
    assert (found.method, found.confidence) == (MatchMethod.COMPONENT, 1.0)
    assert found.reason == "apple / ipados is one of 'iOS and iPadOS'"


def test_description_of_a_multiple_products_entry(aliases: AliasTable) -> None:
    threat = kev(
        "Fortinet", "Multiple Products",
        "FortiOS, FortiPAM, FortiProxy, and FortiSwitchManager contain a path traversal flaw.",
    )  # fmt: skip
    found = match_one(aliases, asset("Fortinet", "FortiGate"), threat)
    assert found is not None
    assert (found.method, found.confidence) == (MatchMethod.DESCRIPTION, DESCRIPTION_CONFIDENCE)
    assert "'fortios' is listed among the affected fortinet products" in found.reason


def test_description_needs_the_same_vendor(aliases: AliasTable) -> None:
    threat = kev("Cisco", "Multiple Products", "Cisco devices and FortiOS contain a flaw.")
    assert match_one(aliases, asset("Fortinet", "FortiGate"), threat) is None


def test_description_without_a_subject_matches_nothing(aliases: AliasTable) -> None:
    threat = kev("Fortinet", "Multiple Products", "Exploitation of FortiOS was observed.")
    assert match_one(aliases, asset("Fortinet", "FortiGate"), threat) is None


def test_product_named_after_the_verb_does_not_count(aliases: AliasTable) -> None:
    threat = kev("Fortinet", "Multiple Products", "FortiProxy contains a flaw like FortiOS.")
    assert match_one(aliases, asset("Fortinet", "FortiGate"), threat) is None


def test_fuzzy_match_in_the_review_band(aliases: AliasTable) -> None:
    threat = kev("Trend Micro", "Worry-Free Business Security Agents")
    found = match_one(aliases, asset("Trend Micro", "Worry-Free Business Security"), threat)
    assert found is not None
    assert found.method is MatchMethod.FUZZY
    assert found.confidence == pytest.approx(0.889, abs=0.001)
    assert Thresholds().status(found.confidence) is MatchStatus.NEEDS_REVIEW
    assert "89% similar" in found.reason


def test_fuzzy_match_of_a_typo_is_automatic(aliases: AliasTable) -> None:
    typo = asset("ConnectWise", "ScreenConect")
    assert match_one(aliases, typo, kev("ConnectWise", "Foo")) is None  # nothing similar
    found = match_one(aliases, typo, kev("ConnectWise", "ScreenConnect"))
    assert found is not None
    assert found.method is MatchMethod.FUZZY
    assert Thresholds().status(found.confidence) is MatchStatus.MATCHED


def test_asd_text_mention_needs_review(aliases: AliasTable) -> None:
    threat = asd("Fortinet releases fixes", "Fortinet urges FortiOS customers to update now.")
    found = match_one(aliases, asset("Fortinet", "FortiGate"), threat)
    assert found is not None
    assert (found.method, found.confidence) == (MatchMethod.TEXT, TEXT_CONFIDENCE)
    assert Thresholds().status(found.confidence) is MatchStatus.NEEDS_REVIEW
    assert found.reason == "the text mentions 'fortinet' and 'fortios'"


def test_asd_text_must_name_the_vendor(aliases: AliasTable) -> None:
    threat = asd("Patch your firewall", "FortiOS customers should update.")
    assert match_one(aliases, asset("Fortinet", "FortiGate"), threat) is None


def test_asd_text_finds_the_name_the_business_wrote(aliases: AliasTable) -> None:
    threat = asd("Synology warning", "Synology NAS owners should apply the update.")
    found = match_one(aliases, asset("Synology", "Synology NAS"), threat)
    assert found is not None and found.method is MatchMethod.TEXT


def test_vendor_alias_counts_in_text(aliases: AliasTable) -> None:
    """An alert may spell "Check Point" as "Checkpoint"."""
    threat = asd("Checkpoint advisory", "Checkpoint has fixed Quantum Security Gateway.")
    found = match_one(aliases, asset("Check Point", "Quantum Security Gateway"), threat)
    assert found is not None and found.method is MatchMethod.TEXT
    assert "'checkpoint'" in found.reason


# ------------------------------------------------------------------ choosing the best


def test_strongest_method_wins(aliases: AliasTable) -> None:
    """A combined name that contains the product exactly beats a fuzzy reading."""
    threat = kev("Trend Micro", "Apex One and Worry-Free Business Security")
    found = match_one(aliases, asset("Trend Micro", "Worry-Free Business Security"), threat)
    assert found is not None and found.method is MatchMethod.COMPONENT


def test_one_candidate_per_asset_and_threat(aliases: AliasTable) -> None:
    threats = [kev("Microsoft", "Office"), kev("Microsoft", "Windows")]
    assets = [asset("Microsoft", "Office 2019", 1), asset("Microsoft", "Windows 10", 2)]
    found = Matcher(threats, aliases, Thresholds()).match(assets)
    assert sorted((c.asset_id, c.threat_id) for c in found) == [
        (1, threats[0].id), (2, threats[1].id),
    ]  # fmt: skip


def test_stricter_thresholds_move_matches_to_review(aliases: AliasTable) -> None:
    threat = kev("Fortinet", "Multiple Products", "FortiOS and FortiProxy contain a flaw.")
    strict = Thresholds(minimum=0.9, automatic=0.99)
    found = match_one(aliases, asset("Fortinet", "FortiGate"), threat, strict)
    assert found is not None
    assert strict.status(found.confidence) is MatchStatus.NEEDS_REVIEW


def test_text_match_dropped_when_minimum_is_above_it(aliases: AliasTable) -> None:
    threat = asd("Fortinet", "Fortinet FortiOS update")
    strict = Thresholds(minimum=0.9, automatic=0.95)
    assert match_one(aliases, asset("Fortinet", "FortiGate"), threat, strict) is None


@pytest.mark.parametrize(("minimum", "automatic"), [(0, 0.9), (0.9, 0.8), (0.9, 1.1)])
def test_thresholds_must_be_in_order(minimum: float, automatic: float) -> None:
    with pytest.raises(ValueError, match="thresholds"):
        Thresholds(minimum, automatic)


def test_no_threats_no_matches(aliases: AliasTable) -> None:
    assert Matcher([], aliases, Thresholds()).match([asset("Microsoft", "Office")]) == []


def test_threat_with_vendor_but_no_product_is_text(aliases: AliasTable) -> None:
    """Defensive: a half-filled record is searched as text, never crashes."""
    threat = ThreatInput(
        id=next(_ids), source="cisa_kev", external_id="CVE-2026-1", title="Fortinet FortiOS",
        description="", vendor="Fortinet", product=None,
    )  # fmt: skip
    found = match_one(aliases, asset("Fortinet", "FortiGate"), threat)
    assert found is not None and found.method is MatchMethod.TEXT


# ------------------------------------------------------------------ false-positive traps

TRAPS = [
    # (asset vendor, asset product, threat vendor, threat product, why it must not match)
    ("Microsoft", "Office", "Trend Micro", "OfficeScan", "different vendor"),
    ("Contoso", "Office", "Contoso", "OfficeScan", "75% similar: below the floor"),
    ("Microsoft", "Windows 11", "Microsoft", "Windows Server", "67% similar"),
    ("Microsoft", "SharePoint Online", "Microsoft", "SharePoint Server", "cloud, not on-prem"),
    ("Microsoft", "Exchange Online", "Microsoft", "Exchange Server", "cloud, not on-prem"),
    ("Microsoft", "Edge", "Google", "Chromium V8", "KEV lists Chromium bugs under Google"),
    ("Apple", "iPhone", "Cisco", "IOS", "Apple iOS is not Cisco IOS"),
    ("Cisco", "IOS", "Apple", "iOS", "and the other way round"),
    ("Foxit", "PDF Reader", "Adobe", "Acrobat and Reader", "different vendor"),
    ("Google", "Chrome OS", "Google", "Chrome", "80% similar: below the floor"),
    ("Fortinet", "FortiManager", "Fortinet", "FortiAnalyzer", "80% similar"),
    ("Fortinet", "FortiClient", "Fortinet", "FortiOS", "different product"),
    ("Synology", "NAS", "QNAP", "QTS", "every vendor's 'NAS' is different"),
    ("Microsoft", "Windows 11", "Microsoft", "Multiple Products", "no subject to read"),
]


@pytest.mark.parametrize(
    ("asset_vendor", "asset_product", "threat_vendor", "threat_product", "why"), TRAPS
)
def test_false_positive_traps(
    aliases: AliasTable,
    asset_vendor: str,
    asset_product: str,
    threat_vendor: str,
    threat_product: str,
    why: str,
) -> None:
    threat = kev(threat_vendor, threat_product)
    assert match_one(aliases, asset(asset_vendor, asset_product), threat) is None, why


def test_trap_officescan_inside_a_combined_name(aliases: AliasTable) -> None:
    """Splitting "Apex One and OfficeScan" must not make Microsoft Office match."""
    threat = kev("Trend Micro", "Apex One and OfficeScan")
    assert match_one(aliases, asset("Microsoft", "Microsoft 365"), threat) is None
    found = match_one(aliases, asset("Trend Micro", "OfficeScan"), threat)
    assert found is not None and found.method is MatchMethod.COMPONENT


def test_trap_ios_inside_bios(aliases: AliasTable) -> None:
    threat = asd("Apple Boot Camp", "Apple has released a BIOS firmware update.")
    assert match_one(aliases, asset("Apple", "iPhone"), threat) is None


def test_trap_short_names_are_not_searched(aliases: AliasTable) -> None:
    """Two-letter names like "os" would appear in almost any alert."""
    threat = asd("Acme", "Acme OS update for all customers.")
    assert match_one(aliases, asset("Acme", "OS"), threat) is None


def test_trap_two_letter_vendor_alias_in_prose(aliases: AliasTable) -> None:
    """ "ms" is an alias of Microsoft, but in text it is usually milliseconds."""
    threat = asd("Slow sign-in", "Office sign-in takes 900 ms on older laptops.")
    assert match_one(aliases, asset("Microsoft", "Office 2019"), threat) is None


def test_trap_office_word_in_prose(aliases: AliasTable) -> None:
    """ "office" appears in prose, but without "microsoft" nothing matches."""
    threat = asd("Small office security", "Every small office should use MFA.")
    assert match_one(aliases, asset("Microsoft", "Office 2019"), threat) is None
