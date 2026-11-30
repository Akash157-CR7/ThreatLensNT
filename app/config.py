"""Application settings, loaded from environment variables (and `.env` in local dev).

Every setting has a matching UPPER_CASE environment variable, e.g. `db_app_password`
is read from `DB_APP_PASSWORD`. Passwords are stored as `SecretStr` so they are masked
if the settings object is ever printed or logged.
"""

from email.utils import parseaddr
from functools import lru_cache
from typing import Annotated, Literal, Self
from urllib.parse import urlsplit

from pydantic import AfterValidator, Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL

PLACEHOLDER_PREFIX = "change-me"
LOCAL_SMTP_HOSTS = frozenset({"mail", "localhost", "127.0.0.1", "::1"})  # Mailpit / local


def _require_https(url: str) -> str:
    """Feeds must be fetched over HTTPS so data can't be tampered with in transit."""
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        raise ValueError("feed URLs must start with https:// and include a host")
    return url


HttpsUrl = Annotated[str, AfterValidator(_require_https)]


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
    collect_on_startup: bool = True  # run every collector once when the worker starts

    # Outbound HTTP (all collectors).
    http_connect_timeout_seconds: float = Field(default=10, gt=0, le=60)
    http_read_timeout_seconds: float = Field(default=30, gt=0, le=300)
    http_max_attempts: int = Field(default=3, ge=1, le=10)
    http_max_response_bytes: int = Field(default=20_000_000, ge=1_000, le=200_000_000)

    # CISA Known Exploited Vulnerabilities (CC0, no key).
    kev_url: HttpsUrl = (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    )
    kev_interval_hours: int = Field(default=6, ge=1, le=168)

    # ASD's ACSC alerts and advisories RSS (CC BY 4.0, no key).
    asd_alerts_url: HttpsUrl = "https://www.cyber.gov.au/rss/alerts"
    asd_advisories_url: HttpsUrl = "https://www.cyber.gov.au/rss/advisories"
    asd_interval_hours: int = Field(default=2, ge=1, le=168)

    # abuse.ch ThreatFox (free Auth-Key, non-commercial use only).
    threatfox_api_url: HttpsUrl = "https://threatfox-api.abuse.ch/api/v1/"
    threatfox_auth_key: SecretStr | None = None
    threatfox_days: int = Field(default=1, ge=1, le=7)  # API maximum is 7
    threatfox_interval_hours: int = Field(default=6, ge=1, le=168)

    # Matching (docs/MATCHING.md). Confidence is 0-1: below `min` is no match, from
    # `min` up to `auto` is "needs review", and `auto` or above is a match.
    match_min_confidence: float = Field(default=0.85, ge=0.5, le=1)
    match_auto_confidence: float = Field(default=0.95, ge=0.5, le=1)
    match_interval_hours: int = Field(default=24, ge=1, le=168)  # refreshes risk scores

    # Email alerts (docs/ALERTS.md). In development every email goes to Mailpit.
    smtp_host: str = "mail"
    smtp_port: int = Field(default=1025, ge=1, le=65535)
    smtp_starttls: bool = False  # required in production unless the host is local
    smtp_username: str | None = None
    smtp_password: SecretStr | None = None
    smtp_timeout_seconds: float = Field(default=10, gt=0, le=120)
    alert_from: str = "ThreatLens NT <alerts@threatlens.example>"
    alert_immediate_min_score: int = Field(default=70, ge=0, le=100)
    alert_max_attempts: int = Field(default=5, ge=1, le=20)
    alert_digest_day: Literal["mon", "tue", "wed", "thu", "fri", "sat", "sun"] = "mon"
    alert_digest_hour: int = Field(default=8, ge=0, le=23)  # Darwin time

    # Dashboard sign-in (docs/DASHBOARD.md).
    session_idle_minutes: int = Field(default=30, ge=5, le=1440)
    session_max_hours: int = Field(default=8, ge=1, le=168)
    cookie_secure: bool | None = None  # unset: Secure cookies in production only
    login_max_failures: int = Field(default=5, ge=1, le=100)  # per email address
    login_max_failures_per_ip: int = Field(default=20, ge=1, le=1000)
    login_window_minutes: int = Field(default=15, ge=1, le=1440)

    # MITRE ATT&CK Enterprise (free, attribution required; docs/DATA_SOURCES.md).
    attack_url: HttpsUrl = (
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
        "enterprise-attack/enterprise-attack.json"
    )
    attack_interval_hours: int = Field(default=168, ge=24, le=720)
    attack_max_bytes: int = Field(default=80_000_000, ge=1_000_000, le=300_000_000)

    # Web hardening (docs/SECURITY.md).
    allowed_hosts: str = "127.0.0.1,localhost"  # comma-separated Host header values
    max_request_bytes: int = Field(default=1_000_000, ge=10_000, le=50_000_000)

    # Refuse passwords found in breaches (Have I Been Pwned, k-anonymity range API).
    pwned_passwords_check: bool = True
    pwned_passwords_url: HttpsUrl = "https://api.pwnedpasswords.com/range/"

    # Data retention, run daily by the worker (docs/SECURITY.md#data-held).
    ioc_retention_days: int = Field(default=180, ge=7, le=3650)
    feed_run_retention_days: int = Field(default=180, ge=7, le=3650)

    def allowed_host_list(self) -> list[str]:
        return [h.strip() for h in self.allowed_hosts.split(",") if h.strip()]

    def secure_cookies(self) -> bool:
        """Whether cookies get the Secure flag (and the __Host- name prefix)."""
        if self.cookie_secure is None:
            return self.environment == "production"
        return self.cookie_secure

    @model_validator(mode="after")
    def production_cookies_are_secure(self) -> Self:
        """A session cookie sent over plain http could be stolen on the network."""
        if self.environment == "production" and self.cookie_secure is False:
            raise ValueError("COOKIE_SECURE=false is not allowed in production")
        return self

    @field_validator("alert_from")
    @classmethod
    def sender_is_one_address(cls, value: str) -> str:
        """A single "Name <address>" with no line breaks (which would allow header injection)."""
        _name, address = parseaddr(value)
        if "\r" in value or "\n" in value or "@" not in address:
            raise ValueError("ALERT_FROM must be one email address, e.g. Name <a@b.example>")
        return value

    @model_validator(mode="after")
    def production_smtp_uses_tls(self) -> Self:
        """Outside this computer, alerts (which name a business's weak spots) need TLS."""
        remote = self.smtp_host not in LOCAL_SMTP_HOSTS
        if self.environment == "production" and remote and not self.smtp_starttls:
            raise ValueError("SMTP_STARTTLS=true is required in production for a remote host")
        return self

    @model_validator(mode="after")
    def match_thresholds_in_order(self) -> Self:
        """The review band must not be upside down."""
        if self.match_auto_confidence < self.match_min_confidence:
            raise ValueError("MATCH_AUTO_CONFIDENCE must be >= MATCH_MIN_CONFIDENCE")
        return self

    @field_validator(
        "threatfox_auth_key", "smtp_username", "smtp_password", "cookie_secure", mode="before"
    )
    @classmethod
    def empty_key_means_none(cls, value: object) -> object:
        """Treat an empty value (e.g. `THREATFOX_AUTH_KEY=`) the same as not set."""
        return None if isinstance(value, str) and not value.strip() else value

    def threatfox_key_configured(self) -> bool:
        """True if a real (non-placeholder) ThreatFox Auth-Key is set."""
        key = self.threatfox_auth_key
        return key is not None and not key.get_secret_value().startswith(PLACEHOLDER_PREFIX)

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
