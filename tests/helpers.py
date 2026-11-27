"""Helpers shared by tests: load fixtures, build HTTP clients that never touch the network."""

from collections.abc import Callable
from pathlib import Path

import httpx2

from app.collectors.http import build_client
from app.config import Settings

FIXTURES = Path(__file__).parent / "fixtures"

Handler = Callable[[httpx2.Request], httpx2.Response]


def fixture_bytes(relative_path: str) -> bytes:
    """Read a saved feed response from tests/fixtures/."""
    return (FIXTURES / relative_path).read_bytes()


def mock_client(settings: Settings, handler: Handler) -> httpx2.Client:
    """A real client configured like production, but answered by `handler` in-process."""
    return build_client(settings, transport=httpx2.MockTransport(handler))


def serve(routes: dict[str, bytes]) -> Handler:
    """Handler that returns fixture bytes by URL path, or 404."""

    def handler(request: httpx2.Request) -> httpx2.Response:
        body = routes.get(request.url.path)
        return httpx2.Response(200, content=body) if body is not None else httpx2.Response(404)

    return handler
