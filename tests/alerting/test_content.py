"""Email content: the four answers, grouping, subjects, credits and reading level."""

from datetime import date

import pytest

from app.alerting.content import ASD_CREDIT, KEV_CREDIT, MAX_ENTRIES, build_content
from app.alerting.plain import FLAW_TYPES, UPDATE_HOW_DEFAULT, UPDATE_HOW_FOR_CATEGORY
from app.matching.score import Band
from app.models import AlertKind
from tests.alerting.helpers import asset, candidate, reading_grade, threat

TODAY = date(2026, 11, 30)


def test_immediate_entry_answers_the_four_questions() -> None:
    content = build_content(AlertKind.IMMEDIATE, "Acme", [candidate(score=95)], TODAY)
    [entry] = content.entries
    assert entry.what.startswith("Attackers are already using a security flaw in Microsoft Windows")
    assert "take full control" in entry.what
    assert entry.affects == ["Microsoft Windows 11"]
    assert "Windows Update" in entry.steps[0]
    assert entry.deadline == "within 2 days, by Wednesday 2 December 2026"
    assert entry.band is Band.CRITICAL
    assert entry.details[0].vendor_url == "https://msrc.microsoft.com/update-guide/x"


def test_one_threat_on_two_assets_is_one_entry() -> None:
    flaw = threat()
    pair = [candidate(asset(product="Windows 10"), flaw, 70),
            candidate(asset(product="Windows 11", version="23H2"), flaw, 70)]  # fmt: skip
    content = build_content(AlertKind.IMMEDIATE, "Acme", pair, TODAY)
    [entry] = content.entries
    assert entry.affects == ["Microsoft Windows 10", "Microsoft Windows 11 (version 23H2)"]
    assert content.total == 1


def test_entries_are_most_urgent_first() -> None:
    low, high = candidate(score=55), candidate(score=90)
    content = build_content(AlertKind.DIGEST, "Acme", [low, high], TODAY)
    assert [e.score for e in content.entries] == [90, 55]


def test_ransomware_is_explained() -> None:
    content = build_content(
        AlertKind.IMMEDIATE, "Acme", [candidate(t=threat(ransomware=True))], TODAY
    )
    assert "Ransomware locks up your files" in (content.entries[0].ransomware_note or "")
    assert "kept offline" in content.entries[0].steps[-1]


def test_multiple_products_entry_is_named_by_vendor() -> None:
    flaw = threat(product="Multiple Products", vendor="Fortinet")
    content = build_content(AlertKind.IMMEDIATE, "Acme", [candidate(t=flaw)], TODAY)
    assert content.entries[0].heading == "several Fortinet products"


def test_asd_entry_says_who_warned_and_credits_asd() -> None:
    warning = threat("Patch your firewalls now", source="asd_acsc", vendor=None, product=None,
                     required_action=None, notes=None)  # fmt: skip
    content = build_content(AlertKind.DIGEST, "Acme", [candidate(t=warning, score=29)], TODAY)
    entry = content.entries[0]
    assert "Australian Signals Directorate" in entry.what
    assert entry.details[0].identifier == "ASD alert"
    assert content.credits == [ASD_CREDIT]


def test_first_summary_groups_by_product() -> None:
    windows = asset(product="Windows 11")
    items = [candidate(windows, threat(), 78), candidate(windows, threat(ransomware=True), 83),
             candidate(windows, threat(), 53), candidate(windows, threat(), 53),
             candidate(asset("Google", "Chrome", category="browser"), threat(), 70)]  # fmt: skip
    content = build_content(AlertKind.FIRST, "Acme", items, TODAY, asset_count=2)
    assert [e.heading for e in content.entries] == ["Microsoft Windows 11", "Google Chrome"]
    first = content.entries[0]
    assert first.what.startswith("Attackers are known to use 4 security flaws in")
    assert first.score == 83
    assert len(first.details) == 3  # the three most urgent, for the IT provider
    assert "1 of these flaws" in (first.ransomware_note or "")
    assert content.total == 5
    assert "watches the 2 products" in content.intro
    assert content.subject == "ThreatLens NT is now watching Acme: 5 known issues to check"


def test_first_summary_single_flaw_wording() -> None:
    content = build_content(AlertKind.FIRST, "Acme", [candidate()], TODAY, asset_count=1)
    assert content.entries[0].what.startswith("Attackers are known to use a security flaw in")
    assert content.entries[0].what.count(" It ") == 1


def test_long_emails_show_the_top_entries_and_count_the_rest() -> None:
    items = [candidate(score=40 + i) for i in range(MAX_ENTRIES + 5)]
    content = build_content(AlertKind.DIGEST, "Acme", items, TODAY)
    assert len(content.entries) == MAX_ENTRIES
    assert (content.hidden, content.hidden_unit, content.total) == (5, "issues", 15)
    assert content.band_summary == "15 medium"


@pytest.mark.parametrize(
    ("kind", "subject"),
    [
        (AlertKind.IMMEDIATE, "Action needed: 1 urgent security issue for Acme"),
        (AlertKind.DIGEST, "Weekly security summary for Acme: 1 issue to fix"),
    ],
)
def test_subjects(kind: AlertKind, subject: str) -> None:
    assert build_content(kind, "Acme", [candidate()], TODAY).subject == subject


def test_plural_subject() -> None:
    content = build_content(AlertKind.IMMEDIATE, "Acme", [candidate(), candidate()], TODAY)
    assert content.subject == "Action needed: 2 urgent security issues for Acme"


def test_kev_credit() -> None:
    assert build_content(AlertKind.DIGEST, "Acme", [candidate()], TODAY).credits == [KEV_CREDIT]


# ------------------------------------------------------------------ reading level

MAX_GRADE = 9  # roughly a Year 9 reader


def test_flaw_meanings_are_easy_to_read() -> None:
    for _pattern, meaning in FLAW_TYPES:
        sentence = f"The flaw {meaning}."
        assert reading_grade(sentence) <= MAX_GRADE, sentence


def test_update_instructions_are_easy_to_read() -> None:
    for template in [*UPDATE_HOW_FOR_CATEGORY.values(), UPDATE_HOW_DEFAULT]:
        text = template.format(product="the device")
        assert reading_grade(text) <= MAX_GRADE, text


@pytest.mark.parametrize("kind", list(AlertKind))
def test_whole_plain_english_part_is_easy_to_read(kind: AlertKind) -> None:
    """Everything a non-technical reader sees, minus the IT-provider details."""
    items = [candidate(t=threat(ransomware=True), score=90), candidate(score=60)]
    content = build_content(kind, "Acme", items, TODAY, asset_count=2)
    parts = [content.intro]
    for entry in content.entries:
        parts += [entry.what, entry.ransomware_note or "", *entry.steps]
    text = " ".join(parts)
    assert reading_grade(text) <= MAX_GRADE, f"grade {reading_grade(text):.1f}: {text}"
