"""Tests for app.config: required secrets, masking, URLs and safe defaults."""

import pytest
from pydantic import ValidationError

from app.config import Settings


def test_app_password_is_required(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DB_APP_PASSWORD")
    with pytest.raises(ValidationError, match="db_app_password"):
        Settings()  # type: ignore[call-arg]


def test_debug_is_off_by_default(settings: Settings) -> None:
    assert settings.debug is False


def test_passwords_are_masked_when_printed(settings: Settings) -> None:
    shown = repr(settings) + str(settings)
    assert "test-app-password" not in shown
    assert "test-owner-password" not in shown


def test_invalid_environment_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENVIRONMENT", "staging")
    with pytest.raises(ValidationError):
        Settings()  # type: ignore[call-arg]


def test_app_url_uses_least_privilege_role(settings: Settings) -> None:
    url = settings.app_database_url()
    assert url.drivername == "postgresql+psycopg"
    assert url.username == "threatlens_app"
    assert url.host == "db.invalid"
    assert url.database == "threatlens"
    assert url.query["connect_timeout"] == "5"
    # Password is hidden when the URL is turned into a string (e.g. in logs).
    assert "test-app-password" not in str(url)


def test_special_characters_in_password_are_escaped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DB_APP_PASSWORD", "p@ss/w:rd#1")
    url = Settings().app_database_url()  # type: ignore[call-arg]
    assert url.password == "p@ss/w:rd#1"
    rendered = url.render_as_string(hide_password=False)
    assert "p%40ss%2Fw%3Ard%231" in rendered
    assert "@db.invalid" in rendered  # host was not confused by the '@' in the password


def test_owner_url_uses_owner_role(settings: Settings) -> None:
    assert settings.owner_database_url().username == "threatlens_owner"


def test_owner_url_requires_owner_password(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DB_OWNER_PASSWORD")
    settings = Settings()  # type: ignore[call-arg]  # app/worker can start without it...
    with pytest.raises(RuntimeError, match="DB_OWNER_PASSWORD"):
        settings.owner_database_url()  # ...but migrations cannot


def test_production_rejects_placeholder_passwords(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("DB_APP_PASSWORD", "change-me-app")
    with pytest.raises(ValidationError, match="placeholder"):
        Settings()  # type: ignore[call-arg]


def test_production_accepts_real_passwords(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENVIRONMENT", "production")
    assert Settings().environment == "production"  # type: ignore[call-arg]


def test_placeholders_allowed_outside_production(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DB_APP_PASSWORD", "change-me-app")
    assert Settings().environment == "test"  # type: ignore[call-arg]


def test_reads_dotenv_file(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    monkeypatch.delenv("DB_APP_PASSWORD")
    (tmp_path / ".env").write_text("DB_APP_PASSWORD=from-dotenv\n", encoding="utf-8")
    assert Settings().db_app_password.get_secret_value() == "from-dotenv"  # type: ignore[call-arg]


def test_feed_urls_must_be_https(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("KEV_URL", "http://www.cisa.gov/feed.json")
    with pytest.raises(ValidationError, match="https"):
        Settings()  # type: ignore[call-arg]


def test_threatfox_days_limited_to_api_maximum(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("THREATFOX_DAYS", "8")
    with pytest.raises(ValidationError):
        Settings()  # type: ignore[call-arg]


def test_threatfox_key_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    assert Settings().threatfox_key_configured() is False  # type: ignore[call-arg]
    monkeypatch.setenv("THREATFOX_AUTH_KEY", "real-looking-key")
    settings = Settings()  # type: ignore[call-arg]
    assert settings.threatfox_key_configured() is True
    assert "real-looking-key" not in repr(settings)


def test_match_thresholds_default(settings: Settings) -> None:
    assert (settings.match_min_confidence, settings.match_auto_confidence) == (0.85, 0.95)


def test_match_thresholds_must_not_be_upside_down(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MATCH_MIN_CONFIDENCE", "0.9")
    monkeypatch.setenv("MATCH_AUTO_CONFIDENCE", "0.8")
    with pytest.raises(ValidationError, match="MATCH_AUTO_CONFIDENCE"):
        Settings()  # type: ignore[call-arg]


def test_match_threshold_range(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MATCH_MIN_CONFIDENCE", "0.1")
    with pytest.raises(ValidationError):
        Settings()  # type: ignore[call-arg]


def test_smtp_defaults_point_at_mailpit(settings: Settings) -> None:
    assert (settings.smtp_host, settings.smtp_port, settings.smtp_starttls) == ("mail", 1025, False)
    assert settings.alert_immediate_min_score == 70


def test_empty_smtp_login_means_none(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SMTP_USERNAME", "")
    monkeypatch.setenv("SMTP_PASSWORD", "")
    settings = Settings()  # type: ignore[call-arg]
    assert settings.smtp_username is None and settings.smtp_password is None


def production(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("DB_APP_PASSWORD", "a-real-password")
    monkeypatch.setenv("DB_OWNER_PASSWORD", "another-real-password")


def test_production_needs_tls_for_a_remote_smtp_host(monkeypatch: pytest.MonkeyPatch) -> None:
    production(monkeypatch)
    monkeypatch.setenv("SMTP_HOST", "smtp.example.org")
    with pytest.raises(ValidationError, match="SMTP_STARTTLS"):
        Settings()  # type: ignore[call-arg]
    monkeypatch.setenv("SMTP_STARTTLS", "true")
    assert Settings().smtp_starttls is True  # type: ignore[call-arg]


def test_production_may_use_local_mailpit_without_tls(monkeypatch: pytest.MonkeyPatch) -> None:
    production(monkeypatch)
    assert Settings().smtp_host == "mail"  # type: ignore[call-arg]


@pytest.mark.parametrize(
    "sender", ["no-address", "A <a@b.example>\r\nBcc: x@y.example", "B <b@c.example>\nX: y"]
)
def test_alert_from_must_be_one_clean_address(monkeypatch: pytest.MonkeyPatch, sender: str) -> None:
    monkeypatch.setenv("ALERT_FROM", sender)
    with pytest.raises(ValidationError, match="ALERT_FROM"):
        Settings()  # type: ignore[call-arg]


def test_cookies_are_secure_only_in_production_by_default(
    monkeypatch: pytest.MonkeyPatch, settings: Settings
) -> None:
    assert settings.secure_cookies() is False
    production(monkeypatch)
    assert Settings().secure_cookies() is True  # type: ignore[call-arg]


def test_production_refuses_insecure_cookies(monkeypatch: pytest.MonkeyPatch) -> None:
    production(monkeypatch)
    monkeypatch.setenv("COOKIE_SECURE", "false")
    with pytest.raises(ValidationError, match="COOKIE_SECURE"):
        Settings()  # type: ignore[call-arg]


def test_empty_cookie_secure_means_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("COOKIE_SECURE", "")
    assert Settings().cookie_secure is None  # type: ignore[call-arg]


def test_allowed_hosts_list(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ALLOWED_HOSTS", " a.example, ,b.example ")
    assert Settings().allowed_host_list() == ["a.example", "b.example"]  # type: ignore[call-arg]
