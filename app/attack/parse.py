"""Read the parts of the ATT&CK Enterprise STIX 2.1 bundle that the dashboard needs.

The bundle (about 55 MB) holds thousands of objects. We keep only:
- "malware" and "tool" objects (ATT&CK "software", e.g. S0154 Cobalt Strike),
- "attack-pattern" objects (techniques, e.g. T1059.001 PowerShell),
- "relationship" objects of type "uses" from software to technique.
Revoked and deprecated objects are skipped, as MITRE recommends.
"""

import json
from dataclasses import dataclass, field
from typing import Any

SOFTWARE_TYPES = frozenset({"malware", "tool"})


class AttackParseError(ValueError):
    """The download is not a usable ATT&CK bundle."""


@dataclass(frozen=True)
class Technique:
    attack_id: str  # "T1059.001"
    name: str
    url: str


@dataclass
class Software:
    attack_id: str  # "S0154"
    name: str
    kind: str  # "malware" or "tool"
    aliases: list[str]
    url: str
    techniques: list[Technique] = field(default_factory=list)


def _attack_reference(obj: dict[str, Any]) -> tuple[str, str] | None:
    """The ATT&CK ID and page URL from an object's external references."""
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            url = ref.get("url") or ""
            if url.startswith("https://attack.mitre.org/"):
                return str(ref["external_id"])[:16], url[:500]
    return None


def _usable(obj: dict[str, Any]) -> bool:
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def parse_bundle(payload: bytes) -> list[Software]:
    """Software entries with their techniques, sorted by ATT&CK ID."""
    try:
        bundle = json.loads(payload)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise AttackParseError("ATT&CK download is not valid JSON") from exc
    if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
        raise AttackParseError("ATT&CK download is not a STIX bundle")
    objects = [o for o in bundle.get("objects") or [] if isinstance(o, dict) and _usable(o)]

    software: dict[str, Software] = {}
    techniques: dict[str, Technique] = {}
    for obj in objects:
        reference = _attack_reference(obj)
        if reference is None:
            continue
        attack_id, url = reference
        name = str(obj.get("name", ""))[:255]
        if obj.get("type") in SOFTWARE_TYPES and name:
            aliases = [str(a)[:255] for a in obj.get("x_mitre_aliases") or [] if a != name]
            software[obj["id"]] = Software(attack_id, name, obj["type"], aliases, url)
        elif obj.get("type") == "attack-pattern" and name:
            techniques[obj["id"]] = Technique(attack_id, name, url)

    for obj in objects:
        if obj.get("type") == "relationship" and obj.get("relationship_type") == "uses":
            user, used = software.get(obj.get("source_ref")), techniques.get(obj.get("target_ref"))
            if user and used and used not in user.techniques:
                user.techniques.append(used)

    for entry in software.values():
        entry.techniques.sort(key=lambda t: t.attack_id)
    if not software:
        raise AttackParseError("ATT&CK download contains no software entries")
    return sorted(software.values(), key=lambda s: s.attack_id)
