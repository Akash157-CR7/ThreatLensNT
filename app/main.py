"""FastAPI application factory.

Run with: uvicorn --factory app.main:create_app
(A factory means importing this module has no side effects, which keeps tests simple.)
"""

from pathlib import Path
from urllib.parse import quote

from fastapi import FastAPI, Request, status
from fastapi.responses import RedirectResponse, Response
from fastapi.staticfiles import StaticFiles

from app import __version__
from app.config import Settings, get_settings
from app.health import router as health_router
from app.log_config import configure_logging
from app.web.deps import CsrfError, ForbiddenError, NotSignedInError
from app.web.routes import auth, matches, organisations, pages
from app.web.security import add_security_headers
from app.web.templating import render

STATIC_DIR = Path(__file__).parent / "web" / "static"


def add_error_handlers(app: FastAPI) -> None:
    """Turn the dashboard's sign-in and permission errors into pages."""

    @app.exception_handler(NotSignedInError)
    async def to_sign_in(request: Request, _exc: NotSignedInError) -> Response:
        if request.headers.get("HX-Request") == "true":
            # HTMX swaps responses into the page; this header makes it load /login instead.
            return Response(status_code=status.HTTP_401_UNAUTHORIZED,
                            headers={"HX-Redirect": "/login"})  # fmt: skip
        target = request.url.path + (f"?{request.url.query}" if request.url.query else "")
        return RedirectResponse(f"/login?next={quote(target, safe='')}",
                                status_code=status.HTTP_303_SEE_OTHER)  # fmt: skip

    @app.exception_handler(ForbiddenError)
    async def forbidden(request: Request, _exc: ForbiddenError) -> Response:
        message = "Your account can view this dashboard but not change it."
        return render(request, "error.html", {"message": message}, status.HTTP_403_FORBIDDEN)

    @app.exception_handler(CsrfError)
    async def csrf_failed(request: Request, _exc: CsrfError) -> Response:
        message = "This page was open too long, or the request came from another site. " \
                  "Please reload the page and try again."  # fmt: skip
        return render(request, "error.html", {"message": message}, status.HTTP_403_FORBIDDEN)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build and configure the web application."""
    settings = settings or get_settings()
    configure_logging(settings.log_level)

    # Interactive API docs are handy in development but are unnecessary attack
    # surface (and load scripts from a CDN), so they are off everywhere else.
    docs_enabled = settings.environment == "development"

    app = FastAPI(
        title="ThreatLens NT",
        version=__version__,
        debug=settings.debug,
        docs_url="/docs" if docs_enabled else None,
        redoc_url=None,
        openapi_url="/openapi.json" if docs_enabled else None,
    )
    add_security_headers(app, docs_enabled=docs_enabled)
    add_error_handlers(app)
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
    app.include_router(health_router)
    for module in (auth, pages, organisations, matches):
        app.include_router(module.router)
    return app
