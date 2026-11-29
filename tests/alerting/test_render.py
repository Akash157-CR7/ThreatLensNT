"""Rendering emails: the four questions in both bodies, escaping, no external resources."""

from datetime import date

import pytest
from jinja2 import UndefinedError

from app.alerting.content import build_content
from app.alerting.render import environment, render
from app.models import AlertKind
from tests.alerting.helpers import asset, candidate, threat

TODAY = date(2026, 11, 30)
QUESTIONS_TEXT = ("WHAT IS HAPPENING?", "DOES IT AFFECT YOU?", "WHAT SHOULD YOU DO?", "BY WHEN?")
QUESTIONS_HTML = ("What is happening?", "Does it affect you?", "What should you do?", "By when?")


@pytest.mark.parametrize("kind", list(AlertKind))
def test_both_bodies_answer_the_four_questions(kind: AlertKind) -> None:
    email = render(build_content(kind, "Acme", [candidate(score=80)], TODAY, asset_count=1))
    assert all(q in email.text for q in QUESTIONS_TEXT)
    assert all(q in email.html for q in QUESTIONS_HTML)
    assert "For your IT provider" in email.text
    assert "This email has no tracking." in email.text


def test_html_escapes_hostile_names() -> None:
    hostile = asset("Evil", '<script>alert("x")</script>', category=None)
    flaw = threat(title="<img src=x onerror=alert(1)> Vulnerability", description="<b>bold</b>")
    email = render(build_content(AlertKind.IMMEDIATE, "<Acme & Co>", [candidate(hostile, flaw)],
                                 TODAY))  # fmt: skip
    assert "<script>" not in email.html
    assert "&lt;script&gt;" in email.html
    assert "<img" not in email.html
    assert "&lt;Acme &amp; Co&gt;" in email.html
    # the plain-text body is not HTML, so it is not escaped
    assert "Hello <Acme & Co>," in email.text


def test_html_loads_nothing_from_outside() -> None:
    """No tracking pixels, remote images, scripts or stylesheets."""
    html = render(build_content(AlertKind.DIGEST, "Acme", [candidate()], TODAY)).html.lower()
    for tag in ("<img", "<script", "<link", "<iframe", "url("):
        assert tag not in html


def test_links_are_shown_in_full() -> None:
    """Showing the real URL as the link text lets people see where it goes."""
    html = render(build_content(AlertKind.DIGEST, "Acme", [candidate()], TODAY)).html
    url = "https://msrc.microsoft.com/update-guide/x"
    assert f'<a href="{url}">{url}</a>' in html


def test_hidden_entries_are_summarised() -> None:
    items = [candidate(score=50) for _ in range(12)]
    email = render(build_content(AlertKind.DIGEST, "Acme", items, TODAY))
    assert "And 2 more issues. Across all 12 issues: 12 medium." in email.text


def test_asd_attribution_appears_when_asd_content_is_included() -> None:
    warning = threat("Firewall warning", source="asd_acsc", vendor=None, product=None)
    email = render(build_content(AlertKind.DIGEST, "Acme", [candidate(t=warning)], TODAY))
    assert "© Commonwealth of Australia, CC BY 4.0" in email.text
    assert "© Commonwealth of Australia, CC BY 4.0" in email.html


def test_missing_values_are_errors_not_blanks() -> None:
    with pytest.raises(UndefinedError):
        environment().from_string("{{ nothing_here }}").render()
