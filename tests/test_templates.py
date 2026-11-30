"""Templates stay compatible with the strict Content Security Policy."""

import re
from pathlib import Path

import pytest

TEMPLATES = sorted((Path(__file__).parent.parent / "app" / "web" / "templates").rglob("*.html"))


@pytest.mark.parametrize("path", TEMPLATES, ids=lambda p: p.name)
def test_no_inline_scripts_styles_or_handlers(path: Path) -> None:
    html = path.read_text(encoding="utf-8")
    assert not re.search(r"<script(?![^>]*\bsrc=)", html), "inline <script>"
    assert "style=" not in html and "<style" not in html, "inline styles"
    assert not re.search(r"\son[a-z]+=", html), "inline event handler"
    assert "hx-on" not in html, "hx-on attributes need eval"
    assert "|safe" not in html, "|safe turns off escaping"


def test_no_external_resources() -> None:
    for path in TEMPLATES:
        html = path.read_text(encoding="utf-8")
        assert not re.search(r'(src|href)="(https?:)?//(?!attack\.mitre)', html), path.name
