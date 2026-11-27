"""Tests for the pure text helpers used by collectors."""

from app.collectors.text import content_hash, extract_cve_ids, html_to_text, safe_http_url


def test_html_to_text_strips_tags_and_decodes_entities() -> None:
    assert html_to_text("<p>Patch&nbsp;now &amp; <b>reboot</b></p>") == "Patch now & reboot"


def test_html_to_text_drops_script_and_style_content() -> None:
    html = "Hello<script>alert('x')</script><style>p{}</style> world"
    assert html_to_text(html) == "Hello world"


def test_html_to_text_collapses_whitespace_and_caps_length() -> None:
    assert html_to_text("a \n\n  b\t c") == "a b c"
    assert len(html_to_text("x" * 10_000, max_length=100)) == 100


def test_extract_cve_ids_dedupes_and_normalises_case() -> None:
    found = extract_cve_ids("Fix CVE-2026-1234 and cve-2026-1234", "also CVE-2025-123456")
    assert found == ["CVE-2025-123456", "CVE-2026-1234"]


def test_extract_cve_ids_ignores_malformed_ids() -> None:
    assert extract_cve_ids("CVE-26-1234 CVE-2026-12 XCVE-2026-1234") == []


def test_safe_http_url_accepts_http_and_https() -> None:
    assert safe_http_url(" https://example.org/a ") == "https://example.org/a"
    assert safe_http_url("http://example.org") == "http://example.org"


def test_safe_http_url_rejects_dangerous_or_empty_values() -> None:
    for value in [None, "", "javascript:alert(1)", "data:text/html,x", "ftp://x.org", "https://"]:
        assert safe_http_url(value) is None


def test_safe_http_url_enforces_host_allow_list() -> None:
    allowed = frozenset({"www.cyber.gov.au"})
    assert safe_http_url("https://www.cyber.gov.au/alert/x", allowed) is not None
    assert safe_http_url("https://cyber.gov.au.evil.example/alert", allowed) is None


def test_content_hash_ignores_key_order_but_detects_changes() -> None:
    assert content_hash({"a": 1, "b": [2]}) == content_hash({"b": [2], "a": 1})
    assert content_hash({"a": 1}) != content_hash({"a": 2})
    assert len(content_hash({})) == 64
