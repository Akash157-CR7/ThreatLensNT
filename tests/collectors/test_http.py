"""Tests for the shared HTTP fetcher: retries, backoff, HTTPS-only and size limits."""

import httpx2
import pytest

from app.collectors.http import (
    USER_AGENT,
    FetchError,
    ResponseTooLargeError,
    RetryPolicy,
    fetch_bytes,
)
from app.config import Settings
from tests.helpers import mock_client

URL = "https://feeds.example.org/feed.json"


class Recorder:
    """Answers requests from a list of responses and records what happened."""

    def __init__(self, *responses: httpx2.Response | Exception) -> None:
        self.responses = list(responses)
        self.requests: list[httpx2.Request] = []
        self.sleeps: list[float] = []

    def handler(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        nxt = self.responses.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)


def fetch(settings: Settings, rec: Recorder, url: str = URL, **kwargs) -> bytes:
    return fetch_bytes(
        mock_client(settings, rec.handler), url, max_bytes=1000, sleep=rec.sleep, **kwargs
    )


def test_success_returns_body_and_sends_user_agent(settings: Settings) -> None:
    rec = Recorder(httpx2.Response(200, content=b"hello"))
    assert fetch(settings, rec) == b"hello"
    assert rec.requests[0].headers["User-Agent"] == USER_AGENT
    assert "ThreatLensNT" in USER_AGENT
    assert rec.sleeps == []


def test_retries_server_error_then_succeeds(settings: Settings) -> None:
    rec = Recorder(httpx2.Response(503), httpx2.Response(200, content=b"ok"))
    assert fetch(settings, rec) == b"ok"
    assert len(rec.requests) == 2
    assert len(rec.sleeps) == 1


def test_honours_retry_after_header(settings: Settings) -> None:
    rec = Recorder(
        httpx2.Response(429, headers={"Retry-After": "7"}), httpx2.Response(200, content=b"ok")
    )
    fetch(settings, rec)
    assert rec.sleeps == [7.0]


def test_retry_after_is_capped(settings: Settings) -> None:
    rec = Recorder(
        httpx2.Response(429, headers={"Retry-After": "99999"}), httpx2.Response(200, content=b"")
    )
    fetch(settings, rec)
    assert rec.sleeps == [60.0]


def test_gives_up_after_max_attempts(settings: Settings) -> None:
    rec = Recorder(httpx2.Response(503), httpx2.Response(503), httpx2.Response(503))
    with pytest.raises(FetchError, match="HTTP 503"):
        fetch(settings, rec)
    assert len(rec.requests) == 3
    assert len(rec.sleeps) == 2


def test_client_errors_are_not_retried(settings: Settings) -> None:
    rec = Recorder(httpx2.Response(404))
    with pytest.raises(FetchError) as excinfo:
        fetch(settings, rec)
    assert str(excinfo.value) == "HTTP 404"  # no URL in the message
    assert len(rec.requests) == 1


def test_timeouts_are_retried_then_reported(settings: Settings) -> None:
    request = httpx2.Request("GET", URL)
    rec = Recorder(*(httpx2.ReadTimeout("slow", request=request) for _ in range(3)))
    with pytest.raises(FetchError, match="ReadTimeout after 3 attempts"):
        fetch(settings, rec)
    assert len(rec.sleeps) == 2


def test_network_error_then_success(settings: Settings) -> None:
    request = httpx2.Request("GET", URL)
    rec = Recorder(
        httpx2.ConnectError("down", request=request), httpx2.Response(200, content=b"ok")
    )
    assert fetch(settings, rec) == b"ok"


def test_refuses_plain_http(settings: Settings) -> None:
    rec = Recorder()
    with pytest.raises(FetchError, match="non-HTTPS"):
        fetch(settings, rec, url="http://feeds.example.org/feed.json")
    assert rec.requests == []


def test_refuses_redirect_to_plain_http(settings: Settings) -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.scheme == "https":
            return httpx2.Response(302, headers={"Location": "http://evil.example.org/"})
        return httpx2.Response(200, content=b"tampered")

    client = mock_client(settings, handler)
    with pytest.raises(FetchError, match="non-HTTPS"):
        fetch_bytes(client, URL, max_bytes=1000)


def test_too_many_redirects(settings: Settings) -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(302, headers={"Location": URL})

    with pytest.raises(FetchError, match="too many redirects"):
        fetch_bytes(mock_client(settings, handler), URL, max_bytes=1000)


def test_rejects_large_declared_content_length(settings: Settings) -> None:
    rec = Recorder(httpx2.Response(200, content=b"x" * 2000))
    with pytest.raises(ResponseTooLargeError):
        fetch(settings, rec)


def test_rejects_large_streamed_body_without_content_length(settings: Settings) -> None:
    # An iterator body is sent chunked, with no Content-Length to check up front.
    rec = Recorder(httpx2.Response(200, content=iter([b"x" * 600, b"x" * 600])))
    with pytest.raises(ResponseTooLargeError):
        fetch(settings, rec)


def test_backoff_grows_exponentially_and_is_capped() -> None:
    policy = RetryPolicy(base_delay_seconds=1, max_delay_seconds=5)
    assert 1 <= policy.backoff(1) < 2
    assert 2 <= policy.backoff(2) < 3
    assert policy.backoff(10) == 5


def test_zero_attempts_is_an_error(settings: Settings) -> None:
    with pytest.raises(FetchError, match="no attempts"):
        fetch(settings, Recorder(), policy=RetryPolicy(max_attempts=0))


def test_user_agent_has_no_github_url() -> None:
    """cyber.gov.au's firewall drops requests whose User-Agent mentions github.com."""
    assert "github.com" not in USER_AGENT.lower()
    assert "non-commercial" in USER_AGENT


def test_fetch_error_carries_status_code(settings: Settings) -> None:
    with pytest.raises(FetchError) as excinfo:
        fetch(settings, Recorder(httpx2.Response(401)))
    assert excinfo.value.status_code == 401
