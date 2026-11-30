"""Parsing the ATT&CK STIX bundle (synthetic sample, no network)."""

import json

import pytest

from app.attack.parse import AttackParseError, parse_bundle
from tests.helpers import fixture_bytes

SAMPLE = "mitre_attack/enterprise_sample.json"


def test_keeps_current_software_with_mitre_ids() -> None:
    software = parse_bundle(fixture_bytes(SAMPLE))
    assert [(s.attack_id, s.name, s.kind) for s in software] == [
        ("S0002", "Mimikatz", "tool"),
        ("S0154", "Cobalt Strike", "malware"),
    ]  # revoked, deprecated, no-ATT&CK-ID and unsafe-URL entries are all skipped


def test_aliases_exclude_the_name_itself() -> None:
    cobalt = parse_bundle(fixture_bytes(SAMPLE))[1]
    assert cobalt.aliases == ["Beacon"]
    assert cobalt.url == "https://attack.mitre.org/software/S0154"


def test_techniques_come_from_current_uses_relationships_only() -> None:
    mimikatz, cobalt = parse_bundle(fixture_bytes(SAMPLE))
    # sorted, no duplicates, no revoked technique, no "mitigates", no revoked relationship
    assert [t.attack_id for t in cobalt.techniques] == ["T1059.001", "T1071.001"]
    assert cobalt.techniques[0].url == "https://attack.mitre.org/techniques/T1059/001"
    assert [t.name for t in mimikatz.techniques] == ["OS Credential Dumping"]


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        (b"\xff not json", "not valid JSON"),
        (json.dumps([1, 2]).encode(), "not a STIX bundle"),
        (json.dumps({"type": "bundle", "objects": []}).encode(), "no software"),
    ],
)
def test_unusable_downloads_are_refused(payload: bytes, message: str) -> None:
    with pytest.raises(AttackParseError, match=message):
        parse_bundle(payload)
