"""Shared, defensive HTTP fetching for all collectors.

Every request:
- identifies us with a clear User-Agent;
- has connect/read timeouts;
- retries transient failures (timeouts, 429, 5xx) with exponential backoff + jitter,
  honouring the server's Retry-After header;
- refuses non-HTTPS URLs, including after redirects;
- aborts responses larger than a size limit (so a broken or hostile server can't
  exhaust memory).
"""

import logging
import random
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx2

from app import __version__
from app.config import Settings

logger = logging.getLogger(__name__)

# Honest and descriptive. Deliberately no repository URL: cyber.gov.au's firewall
# silently drops requests whose User-Agent contains "github.com" (found 2026-11-28),
# a common signature of scraping tools.
USER_AGENT = (
    f"ThreatLensNT/{__version__} "
    "(non-commercial portfolio project; threat alerts for NT small businesses)"
)
RETRYABLE_STATUS = frozenset({429, 500, 502, 503, 504})


class FetchError(Exception):
    """A feed could not be downloaded. The message is safe to store and display."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code  # HTTP status, when the server answered


class ResponseTooLargeError(FetchError):
    """The response exceeded the configured size limit."""


@dataclass(frozen=True)
class RetryPolicy:
    """How many times to try, and how long to wait between tries."""

    max_attempts: int = 3
    base_delay_seconds: float = 1.0
    max_delay_seconds: float = 60.0

    def backoff(self, attempt: int) -> float:
        """Delay before retry number `attempt` (1-based): 1s, 2s, 4s, ... plus jitter.

        Jitter (a small random extra) stops many clients retrying at the same moment.
        """
        delay = self.base_delay_seconds * 2 ** (attempt - 1)
        jitter = random.uniform(0, self.base_delay_seconds)  # noqa: S311  # nosec B311 - timing, not security
        return min(self.max_delay_seconds, delay + jitter)


def build_client(
    settings: Settings, transport: httpx2.BaseTransport | None = None
) -> httpx2.Client:
    """Create an HTTP client with our timeouts and User-Agent.

    `transport` lets tests swap in httpx2.MockTransport so no real network is used.
    """
    return httpx2.Client(
        headers={"User-Agent": USER_AGENT},
        timeout=httpx2.Timeout(
            settings.http_read_timeout_seconds, connect=settings.http_connect_timeout_seconds
        ),
        follow_redirects=True,
        max_redirects=5,
        transport=transport,
    )


def retry_after_seconds(response: httpx2.Response, policy: RetryPolicy) -> float | None:
    """Read a numeric Retry-After header, capped at the policy's maximum delay."""
    value = response.headers.get("Retry-After", "").strip()
    if value.isdigit():
        return min(float(value), policy.max_delay_seconds)
    return None


def fetch_bytes(
    client: httpx2.Client,
    url: str,
    *,
    max_bytes: int,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    json: Any = None,
    policy: RetryPolicy | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> bytes:
    """Download `url` and return the body, or raise FetchError.

    `sleep` is injectable so tests can check retry delays without actually waiting.
    """
    policy = policy or RetryPolicy()
    if httpx2.URL(url).scheme != "https":
        raise FetchError("refusing non-HTTPS URL")

    for attempt in range(1, policy.max_attempts + 1):
        last_attempt = attempt == policy.max_attempts
        try:
            with client.stream(method, url, headers=headers, json=json) as response:
                if response.status_code in RETRYABLE_STATUS and not last_attempt:
                    delay = retry_after_seconds(response, policy) or policy.backoff(attempt)
                    logger.warning(
                        "HTTP %s from %s (attempt %s/%s); retrying in %.1fs",
                        response.status_code, response.url.host, attempt,
                        policy.max_attempts, delay,
                    )  # fmt: skip
                    sleep(delay)
                    continue
                return _read_body(response, max_bytes)
        except (httpx2.TimeoutException, httpx2.NetworkError) as exc:
            if last_attempt:
                raise FetchError(
                    f"{exc.__class__.__name__} after {policy.max_attempts} attempts"
                ) from exc
            delay = policy.backoff(attempt)
            logger.warning(
                "%s (attempt %s/%s); retrying in %.1fs",
                exc.__class__.__name__, attempt, policy.max_attempts, delay,
            )  # fmt: skip
            sleep(delay)
        except httpx2.TooManyRedirects as exc:
            raise FetchError("too many redirects") from exc

    raise FetchError("no attempts were made")  # only reachable if max_attempts < 1


def _read_body(response: httpx2.Response, max_bytes: int) -> bytes:
    """Check status, scheme and size, then read the body in chunks."""
    if response.status_code >= 400:
        # Deliberately not including the URL: it could one day contain a key.
        raise FetchError(f"HTTP {response.status_code}", status_code=response.status_code)
    if response.url.scheme != "https":
        raise FetchError("redirected to a non-HTTPS URL")

    declared = response.headers.get("Content-Length", "")
    if declared.isdigit() and int(declared) > max_bytes:
        raise ResponseTooLargeError(f"response larger than {max_bytes} bytes")

    chunks: list[bytes] = []
    total = 0
    for chunk in response.iter_bytes():
        total += len(chunk)
        if total > max_bytes:  # don't trust Content-Length alone
            raise ResponseTooLargeError(f"response larger than {max_bytes} bytes")
        chunks.append(chunk)
    return b"".join(chunks)
