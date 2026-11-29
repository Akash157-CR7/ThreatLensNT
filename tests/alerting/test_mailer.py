"""Building and sending email. smtplib is replaced by a fake: no network."""

import smtplib
from email.message import EmailMessage
from typing import ClassVar

import pytest

from app.alerting import mailer
from app.alerting.mailer import MailError, SmtpMailer, build_message
from app.config import Settings


def message(**changes: object) -> EmailMessage:
    values: dict[str, object] = {
        "sender": "ThreatLens NT <alerts@threatlens.example>",
        "recipient": "it@acme.example",
        "subject": "Action needed",
        "text": "Hello",
        "html": "<p>Hello</p>",
        "alert_id": 7,
    }
    values.update(changes)
    return build_message(**values)  # type: ignore[arg-type]


def test_message_headers_and_parts() -> None:
    built = message()
    assert built["To"] == "it@acme.example"
    assert built["Auto-Submitted"] == "auto-generated"
    assert built["Message-ID"] == "<threatlens-alert-7@threatlens.local>"
    assert [part.get_content_type() for part in built.iter_parts()] == [
        "text/plain", "text/html",
    ]  # fmt: skip


def test_retries_keep_the_same_message_id() -> None:
    assert message()["Message-ID"] == message()["Message-ID"]


@pytest.mark.parametrize("field", ["subject", "recipient"])
def test_header_injection_is_refused(field: str) -> None:
    with pytest.raises(ValueError):
        message(**{field: "Hi\r\nBcc: victim@example.com"})


class FakeSMTP:
    """Records what SmtpMailer does with the connection."""

    instances: ClassVar[list["FakeSMTP"]] = []
    fail_with: ClassVar[Exception | None] = None

    def __init__(self, host: str, port: int, timeout: float) -> None:
        self.address, self.timeout, self.calls = (host, port), timeout, []
        FakeSMTP.instances.append(self)

    def __enter__(self) -> "FakeSMTP":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.calls.append("quit")

    def starttls(self, context: object) -> None:
        self.calls.append("starttls")

    def login(self, user: str, password: str) -> None:
        self.calls.append(f"login:{user}:{password}")

    def send_message(self, msg: EmailMessage) -> None:
        if FakeSMTP.fail_with:
            raise FakeSMTP.fail_with
        self.calls.append(f"send:{msg['To']}")


@pytest.fixture(autouse=True)
def fake_smtp(monkeypatch: pytest.MonkeyPatch) -> None:
    FakeSMTP.instances, FakeSMTP.fail_with = [], None
    monkeypatch.setattr(mailer.smtplib, "SMTP", FakeSMTP)


def test_sends_to_mailpit_by_default(settings: Settings) -> None:
    SmtpMailer(settings)(message())
    [smtp] = FakeSMTP.instances
    assert smtp.address == ("mail", 1025)
    assert smtp.timeout == 10
    assert smtp.calls == ["send:it@acme.example", "quit"]


def test_starttls_and_login_when_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    for key, value in {"SMTP_HOST": "smtp.example.org", "SMTP_PORT": "587",
                       "SMTP_STARTTLS": "true", "SMTP_USERNAME": "bot",
                       "SMTP_PASSWORD": "pw"}.items():  # fmt: skip
        monkeypatch.setenv(key, value)
    SmtpMailer(Settings())(message())  # type: ignore[call-arg]
    assert FakeSMTP.instances[0].calls == ["starttls", "login:bot:pw", "send:it@acme.example",
                                           "quit"]  # fmt: skip


REFUSED = smtplib.SMTPRecipientsRefused({"a@b.example": (550, b"secret")})


@pytest.mark.parametrize("error", [ConnectionRefusedError("refused"), REFUSED])
def test_failures_become_mail_errors_without_details(settings: Settings, error: Exception) -> None:
    FakeSMTP.fail_with = error
    with pytest.raises(MailError) as caught:
        SmtpMailer(settings)(message())
    assert "secret" not in str(caught.value)
    assert type(error).__name__ in str(caught.value)
