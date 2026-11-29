"""Plain-English rules: flaw meanings, required actions, steps, deadlines, links."""

from datetime import date

import pytest

from app.alerting.plain import (
    GENERIC_FLAW,
    Action,
    RequiredAction,
    action_steps,
    classify_action,
    deadline_text,
    flaw_meaning,
    join_names,
    long_date,
    product_label,
    update_how,
    vendor_link,
)
from app.matching.score import Band


@pytest.mark.parametrize(
    ("title", "expected"),
    [
        ("Microsoft Windows Remote Code Execution Vulnerability", "run their own programs"),
        ("Fortinet FortiOS OS Command Injection Vulnerability", "run commands"),
        ("Microsoft Windows Kernel Privilege Escalation Vulnerability", "take full control"),
        ("Fortinet FortiOS Use of Hard-Coded Credentials Vulnerability", "built-in password"),
        ("Fortinet FortiOS Authentication Bypass Vulnerability", "without a valid password"),
        ("Google Chromium V8 Type Confusion Vulnerability", "memory bug"),
        ("Apple iOS Use-After-Free Vulnerability", "memory bug"),
        ("ConnectWise ScreenConnect Path Traversal Vulnerability", "read or change files"),
        ("Microsoft Windows Link Following Vulnerability", "read or change files"),
        ("Progress MOVEit Transfer SQL Injection Vulnerability", "database"),
        ("Zimbra Cross-Site Scripting (XSS) Vulnerability", "web browser"),
        ("Veeam Backup and Replication Deserialization Vulnerability", "booby-trapped data"),
        ("Citrix Information Disclosure Vulnerability", "private information"),
        ("Cisco IOS Denial-of-Service Vulnerability", "stop it from working"),
        ("Microsoft Windows SmartScreen Security Feature Bypass Vulnerability", "safety"),
        ("Synology DSM Improper Encoding or Escaping of Output Vulnerability", GENERIC_FLAW),
    ],
)
def test_flaw_meaning(title: str, expected: str) -> None:
    assert expected in flaw_meaning(title)


def test_command_injection_is_not_called_remote_code_execution() -> None:
    """Order matters: "OS Command Injection" must not fall through to the RCE phrase."""
    assert "run commands" in flaw_meaning("X OS Command Injection Vulnerability")


@pytest.mark.parametrize(
    ("required_action", "action", "stop_using"),
    [
        ("Apply updates per vendor instructions.", Action.UPDATE, False),
        ("Apply updates per vendor instructions or discontinue use of the product if updates "
         "are unavailable.", Action.UPDATE, True),
        ("Apply mitigations per vendor instructions, follow applicable BOD 22-01 guidance for "
         "cloud services, or discontinue use of the product if mitigations are unavailable.",
         Action.MITIGATE, True),
        ("Apply mitigations in accordance with vendor instructions, ensuring compliance with "
         "CISA's BOD 26-04.", Action.MITIGATE, False),
        ("The impacted product is end-of-life and should be disconnected if still in use.",
         Action.RETIRE, True),
        ("The impacted product is end-of-life (EoL) and/or end-of-service (EoS).",
         Action.RETIRE, True),
        (None, Action.UPDATE, False),
    ],
)  # fmt: skip
def test_classify_action(required_action: str | None, action: Action, stop_using: bool) -> None:
    assert classify_action(required_action) == RequiredAction(action, stop_using)


UPDATE = RequiredAction(Action.UPDATE, stop_using_if_no_fix=False)
MITIGATE_OR_STOP = RequiredAction(Action.MITIGATE, stop_using_if_no_fix=True)
RETIRE = RequiredAction(Action.RETIRE, stop_using_if_no_fix=True)


def steps(required: RequiredAction = UPDATE, **changes: object) -> list[str]:
    values: dict[str, object] = {
        "vendor": "acme", "category": None, "product": "Acme Widget",
        "has_vendor_link": True, "ransomware": False,
    }  # fmt: skip
    values.update(changes)
    return action_steps(required, **values)  # type: ignore[arg-type]


def test_plain_update_is_one_step() -> None:
    expected = "Install the latest version of Acme Widget, or ask your IT provider to do it."
    assert steps() == [expected]


def test_mitigation_adds_a_fallback_step_with_link() -> None:
    result = steps(MITIGATE_OR_STOP)
    assert len(result) == 2
    assert "(link below)" in result[1]
    assert "or stop using Acme Widget until you can" in result[1]


def test_mitigation_without_link() -> None:
    assert "(link below)" not in steps(MITIGATE_OR_STOP, has_vendor_link=False)[1]


def test_nobody_is_told_to_stop_using_windows() -> None:
    result = steps(MITIGATE_OR_STOP, vendor="microsoft", category="os", product="Windows 11")
    assert "Windows Update" in result[0]
    assert not any("stop using" in step for step in result)


def test_update_or_stop() -> None:
    result = steps(RequiredAction(Action.UPDATE, stop_using_if_no_fix=True))
    assert result[1] == "If there is no update yet, stop using Acme Widget until there is."


def test_end_of_life_product_is_replaced() -> None:
    result = steps(RETIRE)
    assert "no longer supported" in result[0]
    assert "disconnect Acme Widget from the internet" in result[1]


def test_ransomware_adds_offline_backups() -> None:
    assert "kept offline" in steps(ransomware=True)[-1]


def test_gateway_device_adds_password_check() -> None:
    assert "admin password" in steps(category="firewall")[-1]


def test_never_more_than_three_steps() -> None:
    assert len(steps(MITIGATE_OR_STOP, category="firewall", ransomware=True)) == 3


@pytest.mark.parametrize(
    ("vendor", "category", "expected"),
    [
        ("microsoft", "os", "Windows Update"),
        ("microsoft", "office", "Update Now"),
        ("apple", "mobile", "Software Update"),
        ("apple", "os", "System Settings"),
        ("google", "mobile", "Android"),
        ("mozilla", "browser", "Help, then About"),
        ("fortinet", "firewall", "firmware"),
        ("synology", "nas", "firmware"),
        ("wordpress", "website", "Dashboard, then Updates"),
        ("myob", "accounting", "Install the latest version"),
        ("acme", None, "Install the latest version"),
    ],
)
def test_update_instructions(vendor: str, category: str | None, expected: str) -> None:
    assert expected in update_how(vendor, category, "Thing")


def test_deadlines_by_band() -> None:
    today = date(2026, 11, 30)
    assert deadline_text(Band.CRITICAL, today) == "within 2 days, by Wednesday 2 December 2026"
    assert deadline_text(Band.HIGH, today) == "within 7 days, by Monday 7 December 2026"
    assert deadline_text(Band.MEDIUM, today).startswith("within 14 days")
    assert deadline_text(Band.LOW, today).startswith("within 30 days")


def test_long_date_has_no_leading_zero() -> None:
    assert long_date(date(2026, 1, 5)) == "Monday 5 January 2026"


@pytest.mark.parametrize(
    ("notes", "expected"),
    [
        ("https://geoserver.org/advisory ; https://github.com/x ; BOD 26-04: "
         "https://www.cisa.gov/news-events/directives", "https://geoserver.org/advisory"),
        ("https://www.cisa.gov/a ; https://msrc.microsoft.com/update-guide/CVE-1",
         "https://msrc.microsoft.com/update-guide/CVE-1"),
        ("https://nvd.nist.gov/vuln/detail/CVE-1", None),
        ("see javascript:alert(1)", None),
        ("http://insecure.example/advisory", None),  # https only
        ("", None),
        (None, None),
    ],
)  # fmt: skip
def test_vendor_link(notes: str | None, expected: str | None) -> None:
    assert vendor_link(notes) == expected


@pytest.mark.parametrize(
    ("vendor", "product", "label"),
    [
        ("Synology", "Synology NAS", "Synology NAS"),
        ("Microsoft", "Windows 11", "Microsoft Windows 11"),
        ("ConnectWise", "ScreenConnect", "ConnectWise ScreenConnect"),
    ],
)
def test_product_label(vendor: str, product: str, label: str) -> None:
    assert product_label(vendor, product) == label


@pytest.mark.parametrize(
    ("names", "joined"),
    [([], ""), (["A"], "A"), (["A", "B"], "A and B"), (["A", "B", "C"], "A, B and C")],
)
def test_join_names(names: list[str], joined: str) -> None:
    assert join_names(names) == joined
