"""Database engine and session helpers (SQLAlchemy 2.x)."""

import logging
from collections.abc import Iterator
from functools import lru_cache

from sqlalchemy import Engine, create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from app.config import get_settings

logger = logging.getLogger(__name__)


@lru_cache
def get_engine() -> Engine:
    """Create the shared connection pool once, using the least-privilege app role."""
    # pool_pre_ping checks a pooled connection is still alive before handing it out.
    return create_engine(get_settings().app_database_url(), pool_pre_ping=True)


@lru_cache
def get_session_factory() -> sessionmaker[Session]:
    """Create the session factory once, bound to the shared engine."""
    return sessionmaker(bind=get_engine(), expire_on_commit=False)


def get_session() -> Iterator[Session]:
    """FastAPI dependency: one session per request, always closed afterwards."""
    with get_session_factory()() as session:
        yield session


def check_database(engine: Engine) -> bool:
    """Return True if the database answers a trivial query, False otherwise.

    The error is logged for operators but never returned, so callers (like the
    health endpoint) can't leak connection details to the outside world.
    """
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
    except SQLAlchemyError as exc:
        logger.warning("Database check failed: %s", exc.__class__.__name__)
        return False
    return True
