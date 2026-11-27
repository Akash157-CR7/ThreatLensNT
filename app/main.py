"""FastAPI application factory.

Run with: uvicorn --factory app.main:create_app
(A factory means importing this module has no side effects, which keeps tests simple.)
"""

from fastapi import FastAPI

from app import __version__
from app.config import Settings, get_settings
from app.health import router as health_router
from app.log_config import configure_logging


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
    app.include_router(health_router)
    return app
