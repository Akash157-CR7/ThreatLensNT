"""HTTP security headers for every response.

The Content Security Policy only allows scripts, styles and images from this site, so
even if some text slipped through unescaped it could not load or run a script. That
is why the templates use no inline <script>, no style="" attributes, and no CDN.
"""

from collections.abc import Awaitable, Callable

from fastapi import FastAPI, Request, Response

CSP = "; ".join([
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self'",
    "connect-src 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "base-uri 'none'",
    "object-src 'none'",
])  # fmt: skip

HEADERS = {
    "Content-Security-Policy": CSP,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",  # older browsers; frame-ancestors covers modern ones
    "Referrer-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "Cross-Origin-Opener-Policy": "same-origin",
}
# Swagger UI (development only) loads its scripts from a CDN, so it can't have our CSP.
DOCS_PATHS = ("/docs", "/openapi.json")


HSTS = "max-age=31536000; includeSubDomains"  # one year; only sent over https setups


def add_security_headers(app: FastAPI, *, docs_enabled: bool, hsts: bool) -> None:
    """Register a middleware that adds the headers above to every response.

    `hsts`: also tell browsers to use https only (production, where cookies are Secure).
    Never sent for plain-http development, where it would lock the browser out.
    """

    @app.middleware("http")
    async def security_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response = await call_next(request)
        skip_csp = docs_enabled and request.url.path.startswith(DOCS_PATHS)
        for name, value in HEADERS.items():
            if not (skip_csp and name == "Content-Security-Policy"):
                response.headers.setdefault(name, value)
        if hsts:
            response.headers.setdefault("Strict-Transport-Security", HSTS)
        if response.headers.get("content-type", "").startswith("text/html"):
            # Signed-in pages must not be kept by the browser or a shared cache.
            response.headers["Cache-Control"] = "no-store"
        return response
