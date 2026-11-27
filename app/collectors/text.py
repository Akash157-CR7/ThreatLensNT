"""Small, pure helpers for cleaning feed text. No I/O, easy to unit-test."""

import hashlib
import json
import re
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlsplit

CVE_PATTERN = re.compile(r"\bCVE-\d{4}-\d{4,19}\b", re.IGNORECASE)
_WHITESPACE = re.compile(r"\s+")


class _TextExtractor(HTMLParser):
    """Collects only the text content of an HTML fragment, dropping every tag."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)  # turns &nbsp; / &amp; into characters
        self.parts: list[str] = []
        self._skip_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"script", "style"}:
            self._skip_depth += 1

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style"} and self._skip_depth:
            self._skip_depth -= 1

    def handle_data(self, data: str) -> None:
        if not self._skip_depth:
            self.parts.append(data)


def html_to_text(fragment: str, max_length: int = 5000) -> str:
    """Turn an HTML fragment into plain, single-spaced text.

    Feed descriptions can contain HTML. Storing plain text means a malicious or
    broken feed can never inject markup/scripts into our dashboard or emails.
    """
    parser = _TextExtractor()
    parser.feed(fragment)
    parser.close()
    text = _WHITESPACE.sub(" ", "".join(parser.parts)).strip()
    return text[:max_length]


def extract_cve_ids(*texts: str) -> list[str]:
    """Find CVE IDs mentioned in free text; upper-cased, de-duplicated and sorted."""
    found = {match.upper() for text in texts for match in CVE_PATTERN.findall(text)}
    return sorted(found)


def safe_http_url(value: str | None, allowed_hosts: frozenset[str] | None = None) -> str | None:
    """Return the URL only if it is http(s) (and on an allowed host), else None.

    Blocks `javascript:` and other schemes that would be dangerous as links.
    """
    if not value:
        return None
    value = value.strip()
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return None
    if allowed_hosts is not None and parts.hostname.lower() not in allowed_hosts:
        return None
    return value[:2048]


def content_hash(data: Any) -> str:
    """Stable SHA-256 of JSON-serialisable data (key order doesn't matter)."""
    canonical = json.dumps(data, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
