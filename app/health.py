"""Health-check endpoints used by Docker and monitoring."""

from typing import Annotated

from fastapi import APIRouter, Depends, status
from fastapi.responses import JSONResponse

from app.db import check_database, get_engine

router = APIRouter(tags=["health"])


def database_is_ready() -> bool:
    """Dependency wrapper so tests can swap in a fake database check."""
    return check_database(get_engine())


@router.get("/health")
def liveness() -> dict[str, str]:
    """Liveness: the web process is running. Deliberately does not touch the database."""
    return {"status": "ok"}


@router.get("/health/ready")
def readiness(db_ok: Annotated[bool, Depends(database_is_ready)]) -> JSONResponse:
    """Readiness: the app can reach the database. Returns 503 if not."""
    if db_ok:
        return JSONResponse({"status": "ok", "checks": {"database": "ok"}})
    return JSONResponse(
        {"status": "unavailable", "checks": {"database": "unavailable"}},
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
    )
