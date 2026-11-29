"""Plain-English wording for alerts. Pure functions and fixed phrases, no I/O.

Rewriting is done with rules, not an AI service: the wording is the same every run,
every phrase is tested, and it costs nothing. The original technical text is kept in
the email's "For your IT provider" section, so nothing is lost by simplifying.

Readers are small-business owners with no IT staff, so the phrases avoid jargon. Where a
technical word can't be avoided, the sentence explains it.
"""

import re
from dataclasses import dataclass
from datetime import date, timedelta
from enum import StrEnum
from urllib.parse import urlsplit

from app.collectors.text import safe_http_url
from app.matching.score import Band

# ----------------------------------------------------------------- what the flaw does

# (pattern found in the KEV title, what it means). First match wins, so specific
# patterns come before general ones. Covers 88% of KEV titles (docs/ALERTS.md).
FLAW_TYPES: tuple[tuple[re.Pattern[str], str], ...] = tuple(
    (re.compile(pattern, re.IGNORECASE), meaning)
    for pattern, meaning in (
        (r"command injection|os command",
         "lets an attacker run commands on the device as if they were you"),
        (r"code execution|code injection|command execution|malicious code|template injection",
         "lets an attacker run their own programs on it, often from anywhere on the internet"),
        (r"privilege escalation|elevation of privilege|privilege management|default permissions",
         "lets someone who has already got in a little way (for example through a fake "
         "email) take full control"),
        (r"hard-coded|hardcoded|default credential",
         "has a built-in password that attackers already know"),
        (r"authentication bypass|improper authentication|missing authentication|"
         r"weak authentication|authorization|access control",
         "lets an attacker get in without a valid password"),
        (r"use-after-free|out-of-bounds|buffer overflow|memory corruption|memory buffer|"
         r"type confusion|heap|integer overflow|double free|pointer dereference|"
         r"race condition|toctou",
         "is a memory bug that attackers can use to crash it or take control of it"),
        (r"path traversal|directory traversal|link following|file inclusion|arbitrary file",
         "lets an attacker read or change files they should not be able to reach"),
        (r"sql injection",
         "lets an attacker read or change the information stored in its database"),
        (r"cross-site scripting|\bxss\b",
         "lets an attacker run code in your web browser when you open a booby-trapped page"),
        (r"cross-site request forgery|\bcsrf\b",
         "lets an attacker trick your browser into making changes while you are logged in"),
        (r"deserialization",
         "lets an attacker send it booby-trapped data that makes it run their code"),
        (r"server-side request forgery|\bssrf\b",
         "lets an attacker use it to reach other computers on your network"),
        (r"upload", "lets an attacker upload a harmful file and then run it"),
        (r"information disclosure|exposure of sensitive|information exposure",
         "lets an attacker see private information, such as passwords or files"),
        (r"denial of service|denial-of-service",
         "lets an attacker crash it or stop it from working"),
        (r"security feature bypass|protection mechanism|sandbox|integrity check",
         "lets an attacker get around one of its built-in safety features"),
        (r"spoofing", "lets an attacker pretend to be someone or something you trust"),
        (r"input validation",
         "does not check the data it receives, which attackers use to break in"),
        (r"entity reference|xml injection",
         "can be tricked by a harmful file into leaking data or running code"),
    )
)  # fmt: skip
GENERIC_FLAW = "could let attackers get in or cause damage"

RANSOMWARE_NOTE = (
    "Ransomware gangs are known to use this flaw. Ransomware locks up your files and "
    "demands money to unlock them."
)
VERSION_NOTE = (
    "We don't know which version you run. If it is already fully up to date, you are "
    "probably safe, but please check."
)


def flaw_meaning(title: str) -> str:
    """What a KEV vulnerability lets attackers do, in plain words."""
    for pattern, meaning in FLAW_TYPES:
        if pattern.search(title):
            return meaning
    return GENERIC_FLAW


# ----------------------------------------------------------------- what to do


class Action(StrEnum):
    """The three kinds of KEV "required action", as seen in the real catalogue."""

    UPDATE = "update"  # "Apply updates per vendor instructions."
    MITIGATE = "mitigate"  # "Apply mitigations per vendor instructions ..."
    RETIRE = "retire"  # "The impacted product is end-of-life ..."


@dataclass(frozen=True)
class RequiredAction:
    """A KEV required action, reduced to what matters for a small business."""

    action: Action
    stop_using_if_no_fix: bool  # the action says "or discontinue use ..."


_RETIRE = re.compile(r"end-of-life|end of life|\beol\b|end-of-service|\beos\b", re.IGNORECASE)
_MITIGATE = re.compile(r"mitigation|remediation", re.IGNORECASE)
_DISCONTINUE = re.compile(r"discontinue|disconnect", re.IGNORECASE)


def classify_action(required_action: str | None) -> RequiredAction:
    """Read a KEV required action. US-government references (BOD 22-01) are ignored."""
    text = required_action or ""
    if _RETIRE.search(text):
        return RequiredAction(Action.RETIRE, stop_using_if_no_fix=True)
    action = Action.MITIGATE if _MITIGATE.search(text) else Action.UPDATE
    return RequiredAction(action, stop_using_if_no_fix=bool(_DISCONTINUE.search(text)))


# How to update, by (vendor, category) first, then by category. {product} is filled in.
UPDATE_HOW_FOR_VENDOR: dict[tuple[str, str], str] = {
    ("microsoft", "os"): (
        "On each Windows computer, open Settings, then Windows Update. Click "
        '"Check for updates", install everything, then restart.'
    ),
    ("microsoft", "office"): (
        "Open Word or Excel and go to File, then Account, then Update Options, then "
        "Update Now. Do this on each computer."
    ),
    ("apple", "mobile"): (
        "On each iPhone and iPad, open Settings, then General, then Software Update, "
        "and install the latest version."
    ),
    ("apple", "os"): (
        "On each Mac, open System Settings, then General, then Software Update, and "
        "install the latest version."
    ),
    ("google", "mobile"): (
        "On each Android phone, open Settings, then System, then Software update, and "
        "install the latest version."
    ),
}
DEVICE = (
    "Log in to the {product} admin page and install the latest firmware (the "
    "device's own software). If you are not sure how, ask your IT provider."
)
UPDATE_HOW_FOR_CATEGORY: dict[str, str] = {
    "browser": (
        "Open {product}, go to its menu, then Help, then About. Let it update, then "
        "close it and open it again."
    ),
    "firewall": DEVICE,
    "router": DEVICE,
    "wifi": DEVICE,
    "nas": DEVICE,
    "website": (
        "Back up your website, then log in to its admin area and install all "
        "updates. For WordPress, go to Dashboard, then Updates."
    ),
}
UPDATE_HOW_DEFAULT = "Install the latest version of {product}, or ask your IT provider to do it."

# Products nobody can simply stop using (KEV's "discontinue use" isn't real advice here).
ALWAYS_UPDATABLE = frozenset({"os", "office", "mobile"})

# Products that are a way into the business: worth a password check after updating.
GATEWAY_CATEGORIES = frozenset({"firewall", "router", "wifi", "nas", "remote-access", "backup"})


def update_how(vendor: str, category: str | None, product: str) -> str:
    """Step-by-step update instructions for one kind of product."""
    template = UPDATE_HOW_FOR_VENDOR.get((vendor, category or "")) or UPDATE_HOW_FOR_CATEGORY.get(
        category or "", UPDATE_HOW_DEFAULT
    )
    return template.format(product=product)


def action_steps(
    required: RequiredAction,
    *,
    vendor: str,
    category: str | None,
    product: str,
    has_vendor_link: bool,
    ransomware: bool,
) -> list[str]:
    """One to three numbered steps, most important first."""
    if required.action is Action.RETIRE:
        steps = [
            f"{product} is no longer supported, so this will never be fixed. Replace it "
            "with a supported product.",
            f"Until you do, disconnect {product} from the internet, or stop using it.",
        ]
    else:
        steps = [update_how(vendor, category, product)]
        if required.action is Action.MITIGATE:
            step = "If you can't update straight away, follow the vendor's instructions"
            if has_vendor_link:
                step += " (link below)"
            step += " to lower the risk"
            if required.stop_using_if_no_fix and category not in ALWAYS_UPDATABLE:
                step += f", or stop using {product} until you can"
            steps.append(step + ".")
        elif required.stop_using_if_no_fix and category not in ALWAYS_UPDATABLE:
            steps.append(f"If there is no update yet, stop using {product} until there is.")

    if ransomware:
        steps.append(
            "Check that your backups work and that one copy is kept offline (not plugged "
            "in to your computers), so you can recover if ransomware strikes."
        )
    elif category in GATEWAY_CATEGORIES:
        steps.append(
            f"Change the admin password for {product} and look for user accounts you "
            "don't recognise."
        )
    return steps[:3]


# ----------------------------------------------------------------- by when

DEADLINE_DAYS: dict[Band, int] = {Band.CRITICAL: 2, Band.HIGH: 7, Band.MEDIUM: 14, Band.LOW: 30}


def deadline(band: Band, today: date) -> date:
    """Our own deadline, from the risk band (KEV's due date is for US agencies)."""
    return today + timedelta(days=DEADLINE_DAYS[band])


def long_date(day: date) -> str:
    """e.g. "Wednesday 2 December 2026" (no leading zero, Australian order)."""
    return f"{day:%A} {day.day} {day:%B %Y}"


def deadline_text(band: Band, today: date) -> str:
    days = DEADLINE_DAYS[band]
    return f"within {days} days, by {long_date(deadline(band, today))}"


# ----------------------------------------------------------------- links

_URL = re.compile(r"https://[^\s;,]+")
NOT_VENDOR_HOSTS = ("cisa.gov", "nvd.nist.gov", "cve.org", "cve.mitre.org")


def vendor_link(notes: str | None) -> str | None:
    """The first vendor advisory link in KEV's notes, skipping US-government links."""
    for candidate in _URL.findall(notes or ""):
        url = safe_http_url(candidate.rstrip(".)"))
        host = (urlsplit(url).hostname or "") if url else ""
        if url and not any(host == h or host.endswith(f".{h}") for h in NOT_VENDOR_HOSTS):
            return url
    return None


def product_label(vendor: str, product: str) -> str:
    """ "Synology" + "Synology NAS" -> "Synology NAS"; "Microsoft" + "Windows 11" ->
    "Microsoft Windows 11"."""
    if product.casefold().startswith(vendor.casefold()):
        return product
    return f"{vendor} {product}"


def join_names(names: list[str]) -> str:
    """["A"] -> "A"; ["A", "B"] -> "A and B"; ["A", "B", "C"] -> "A, B and C"."""
    if len(names) <= 1:
        return "".join(names)
    return f"{', '.join(names[:-1])} and {names[-1]}"
