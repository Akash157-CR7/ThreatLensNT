"""Alembic migration environment.

Migrations connect as the schema-owner role (DB_OWNER_USER / DB_OWNER_PASSWORD),
which is the only role allowed to create or alter tables. The app and worker use
a separate, lower-privilege role.
"""

from logging.config import fileConfig

from alembic import context
from sqlalchemy import Connection, create_engine
from sqlalchemy.pool import NullPool

from app.config import get_settings
from app.models import Base

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name, disable_existing_loggers=False)

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    """Print the SQL instead of running it (`alembic upgrade head --sql`).

    Only the dialect is needed here, so no credentials are used.
    """
    context.configure(
        url="postgresql+psycopg://",
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def _run_with(connection: Connection) -> None:
    context.configure(connection=connection, target_metadata=target_metadata, compare_type=True)
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    """Apply migrations, as the owner role (or on a connection supplied by tests)."""
    supplied = config.attributes.get("connection")
    if supplied is not None:
        _run_with(supplied)
        return
    engine = create_engine(get_settings().owner_database_url(), poolclass=NullPool)
    with engine.connect() as connection:
        _run_with(connection)


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
