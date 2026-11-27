"""ORM models. Import every model module here so Alembic can see all tables."""

from app.models.base import Base

__all__ = ["Base"]
