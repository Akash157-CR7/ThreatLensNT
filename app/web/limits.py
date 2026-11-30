"""Refuse request bodies over a size limit (HTTP 413) before the app reads them.

Without this, a single huge POST would be read into memory in full. Both a declared
Content-Length and the bytes actually streamed are checked, so a client can't get
round it by leaving Content-Length out.
"""

import contextlib

from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send


class RequestTooLargeError(Exception):
    """The body grew past the limit while being read."""


class RequestSizeLimit:
    """ASGI middleware: answer 413 when a request body is larger than `max_bytes`."""

    def __init__(self, app: ASGIApp, max_bytes: int) -> None:
        self.app = app
        self.max_bytes = max_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        too_large = PlainTextResponse("Request too large", status_code=413)
        declared = dict(scope["headers"]).get(b"content-length", b"")
        if declared.isdigit() and int(declared) > self.max_bytes:
            await too_large(scope, receive, send)
            return

        received = 0
        exceeded = False
        response_started = False

        async def counted() -> Message:
            nonlocal received, exceeded
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    exceeded = True
                    raise RequestTooLargeError
            return message

        async def guarded_send(message: Message) -> None:
            # Frameworks may catch our error while parsing a form and answer 400; once the
            # limit is exceeded we drop their answer and send a clear 413 instead.
            nonlocal response_started
            if exceeded and not response_started:
                return
            response_started = True
            await send(message)

        with contextlib.suppress(RequestTooLargeError):  # we answer below instead
            await self.app(scope, counted, guarded_send)
        if exceeded and not response_started:
            await too_large(scope, receive, send)
