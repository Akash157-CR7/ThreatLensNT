"""Application settings, loaded from environment variables (and `.env` in local dev).

Every setting has a matching UPPER_CASE environment variable, e.g. `db_app_password`
is read from `DB_APP_PASSWORD`. Passwords are stored as `SecretStr` so they are masked
if the settings object is ever printed or logged.
"""

from functools import lru_cache
from typing import Literal, Self

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL

PLACEHOLDER_PREFIX = "change-me"


class Settings(BaseSettings):
    """All runtime configuration for the web app, worker and migrations."""

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    environment: Literal["development", "test", "production"] = "development"
    debug: bool = False  # never on unless explicitly enabled
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    # Database connection details.
    db_host: str = "db"
    db_port: int = Field(default=5432, ge=1, le=65535)
    db_name: str = "threatlens"
    db_connect_timeout_seconds: int = Field(default=5, ge=1, le=60)

    # Runtime role: can read/write rows only (used by app + worker). Required.
    db_app_user: str = "threatlens_app"
    db_app_password: SecretStr

    # Owner role: can change the schema (used only by Alembic migrations). Optional,
    # so the app and worker containers never need to be given this password.
    db_owner_user: str = "threatlens_owner"
    db_owner_password: SecretStr | None = None

    # Worker.
    worker_heartbeat_minutes: int = Field(default=5, ge=1, le=1440)

    @model_validator(mode="after")
    def reject_placeholder_passwords_in_production(self) -> Self:
        """Stop production from starting with the example passwords from `.env.example`."""
        if self.environment != "production":
            return self
        secrets = [self.db_app_password, self.db_owner_password]
        if any(s and s.get_secret_value().startswith(PLACEHOLDER_PREFIX) for s in secrets):
            raise ValueError(
                "placeholder passwords from .env.example are not allowed in production"
            )
        return self

    def _url(self, user: str, password: SecretStr) -> URL:
        # URL.create escapes special characters in the password safely, which
        # string formatting ("postgresql://user:pass@...") would not.
        return URL.create(
            drivername="postgresql+psycopg",
            username=user,
            password=password.get_secret_value(),
            host=self.db_host,
            port=self.db_port,
            database=self.db_name,
            query={"connect_timeout": str(self.db_connect_timeout_seconds)},
        )

    def app_database_url(self) -> URL:
        """Connection URL for the least-privilege runtime role."""
        return self._url(self.db_app_user, self.db_app_password)

    def owner_database_url(self) -> URL:
        """Connection URL for the schema-owner role. Only migrations should call this."""
        if self.db_owner_password is None:
            raise RuntimeError("DB_OWNER_PASSWORD is not set; it is only needed for migrations")
        return self._url(self.db_owner_user, self.db_owner_password)


@lru_cache
def get_settings() -> Settings:
    """Return the settings, read once and cached for the life of the process."""
    return Settings()  # type: ignore[call-arg]  # values come from the environment
