"""?next= after sign-in can only lead to a page on this site (no open redirect)."""

import pytest

from app.web.routes.auth import safe_next


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("/matches?status=needs_review", "/matches?status=needs_review"),
        ("/organisations/2", "/organisations/2"),
        ("/alerts#top", "/alerts"),  # fragments are dropped
        ("/%09/evil.example", "/%09/evil.example"),  # encoded: stays a path on this site
    ],
)
def test_same_site_paths_are_kept(value: str, expected: str) -> None:
    assert safe_next(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        None, "", "matches", "//evil.example/x", "https://evil.example", "http:/evil.example",
        "javascript:alert(1)", "/\\evil.example", "/\t/evil.example", "/\n/evil.example",
        "/ /evil.example", "/" + chr(0x2028) + "/evil.example", "/\x00/x",
    ],
)  # fmt: skip
def test_anything_else_goes_home(value: str | None) -> None:
    assert safe_next(value) == "/"
