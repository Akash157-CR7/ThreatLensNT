"""docker-compose.yml passes each setting to the container that needs it, and no more.

Regression guard: in Phases 4-5 the MATCH_*, SMTP_* and ALERT_* settings were in
.env.example but never passed to any container, so editing them in .env had no effect.
"""

from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))

# Used by docker compose itself (ports, the database container), not by our Python code.
COMPOSE_ONLY = {"APP_PORT", "MAILPIT_UI_PORT", "POSTGRES_PASSWORD"}
# Secrets the web app must never see (least privilege: it can't leak what it doesn't have).
NOT_FOR_THE_WEB_APP = {
    "POSTGRES_PASSWORD", "DB_OWNER_PASSWORD", "THREATFOX_AUTH_KEY", "SMTP_PASSWORD",
    "SMTP_USERNAME",
}  # fmt: skip
WEB_APP_PREFIXES = (
    "SESSION_", "COOKIE_", "LOGIN_", "MATCH_MIN", "MATCH_AUTO", "ALLOWED_HOSTS", "PWNED_",
)  # fmt: skip


def example_keys() -> list[str]:
    keys = []
    for line in (ROOT / ".env.example").read_text(encoding="utf-8").splitlines():
        key, sep, _ = line.partition("=")
        if sep and not line.lstrip().startswith("#"):
            keys.append(key.strip())
    return keys


def environment(service: str) -> set[str]:
    return set(COMPOSE["services"][service].get("environment", {}))


@pytest.mark.parametrize("key", example_keys())
def test_every_setting_reaches_a_container(key: str) -> None:
    if key in COMPOSE_ONLY:
        return
    services = [name for name in COMPOSE["services"] if key in environment(name)]
    assert services, f"{key} is in .env.example but no container receives it"


@pytest.mark.parametrize("key", [k for k in example_keys() if k.startswith(WEB_APP_PREFIXES)])
def test_web_app_gets_its_settings(key: str) -> None:
    assert key in environment("app")


def test_web_app_gets_no_other_secrets() -> None:
    assert environment("app") & NOT_FOR_THE_WEB_APP == set()


@pytest.mark.parametrize(
    "prefix",
    ["SMTP_", "ALERT_", "MATCH_", "THREATFOX_", "ATTACK_", "KEV_", "ASD_", "IOC_", "FEED_RUN_"],
)
def test_worker_gets_its_settings(prefix: str) -> None:
    for key in (k for k in example_keys() if k.startswith(prefix)):
        assert key in environment("worker"), key
