"""Pwned Passwords range check, with a fake server (no network)."""

import httpx2
import pytest

from app.auth.pwned import breach_count, sha1_hex
from app.collectors.http import FetchError
from app.config import Settings
from tests.helpers import mock_client

URL = "https://api.pwnedpasswords.com/range/"
PASSWORD = "password123456"  # gitleaks:allow - a famously breached example


def server(seen: list[httpx2.Request], lines: str, status: int = 200):
    def handler(request: httpx2.Request) -> httpx2.Response:
        seen.append(request)
        return httpx2.Response(status, text=lines)

    return handler


def test_found_in_breaches_and_only_the_prefix_is_sent(settings: Settings) -> None:
    digest = sha1_hex(PASSWORD)
    seen: list[httpx2.Request] = []
    body = f"0000000000000000000000000000000000A:0\r\n{digest[5:]}:42\r\n"
    client = mock_client(settings, server(seen, body))
    assert breach_count(PASSWORD, client, URL) == 42
    request = seen[0]
    assert str(request.url) == URL + digest[:5]
    assert digest[5:] not in str(request.url) and PASSWORD not in str(request.url)
    assert request.headers["Add-Padding"] == "true"


def test_not_found(settings: Settings) -> None:
    client = mock_client(settings, server([], "ABCDEF:3\r\n"))
    assert breach_count("a-very-unusual-passphrase-91", client, URL) == 0


def test_padding_lines_count_as_not_found(settings: Settings) -> None:
    digest = sha1_hex(PASSWORD)
    client = mock_client(settings, server([], f"{digest[5:]}:0\r\n"))
    assert breach_count(PASSWORD, client, URL) == 0


def test_service_errors_are_raised_for_the_caller(settings: Settings) -> None:
    client = mock_client(settings, server([], "", status=503))
    with pytest.raises(FetchError):
        breach_count(PASSWORD, client, URL)
