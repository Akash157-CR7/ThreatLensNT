"""`python -m app.alerts`, end to end against the test database, with a fake mailer."""

from email.message import EmailMessage

import pytest
from sqlalchemy.orm import Session, sessionmaker

from app import alerts
from app.alerting.mailer import MailError
from app.config import Settings
from app.matching.store import match_all


class Outbox:
    sent: list[EmailMessage] = []  # noqa: RUF012 - reset by the fixture
    fail = False

    def __init__(self, _settings: Settings) -> None: ...

    def __call__(self, message: EmailMessage) -> None:
        if Outbox.fail:
            raise MailError("SMTP delivery failed (ConnectionRefusedError)")
        Outbox.sent.append(message)


@pytest.fixture(autouse=True)
def wired(
    monkeypatch: pytest.MonkeyPatch, matching_db: sessionmaker[Session], settings: Settings
) -> None:
    match_all(matching_db, settings)
    Outbox.sent, Outbox.fail = [], False
    monkeypatch.setattr(alerts, "get_session_factory", lambda: matching_db)
    monkeypatch.setattr(alerts, "SmtpMailer", Outbox)


def run(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str, str]:
    code = alerts.main(list(args))
    out, err = capsys.readouterr()
    return code, out, err


def test_preview_sends_nothing(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(capsys, "preview", "--org", "1")
    assert code == 0
    assert "Preview (first alert, 2 matches). Nothing was saved or sent." in out
    assert "Subject: ThreatLens NT is now watching Top End Ledger Co.: 2 known issues" in out
    assert "WHAT SHOULD YOU DO?" in out
    assert Outbox.sent == []


def test_preview_html(capsys: pytest.CaptureFixture[str]) -> None:
    _, out, _ = run(capsys, "preview", "--org", "1", "--html")
    assert "<!doctype html>" in out


def test_send_then_history(capsys: pytest.CaptureFixture[str]) -> None:
    code, out, _ = run(capsys, "send")
    assert code == 0
    assert "Top End Ledger Co." in out and "first" in out
    assert "http://127.0.0.1:8025" in out
    assert len(Outbox.sent) == 3

    _, out, _ = run(capsys, "history", "--org", "1")
    assert "first" in out and "sent" in out
    _, out, _ = run(capsys, "history", "--org", "1", "--show", "1")
    assert out.startswith("Subject: ThreatLens NT is now watching Top End Ledger Co.")
    assert "To: it@topendledger.example" in out

    _, out, _ = run(capsys, "preview", "--org", "1")
    assert "Nothing to send" in out


def test_send_one_and_digest(capsys: pytest.CaptureFixture[str]) -> None:
    run(capsys, "send", "--org", "2")
    assert len(Outbox.sent) == 1
    code, _, _ = run(capsys, "digest", "--org", "2")
    assert code == 0 and len(Outbox.sent) == 1  # nothing new for the digest


def test_failed_delivery_exits_1(capsys: pytest.CaptureFixture[str]) -> None:
    Outbox.fail = True
    code, _, _ = run(capsys, "send", "--org", "1")
    assert code == 1
    _, out, _ = run(capsys, "history", "--org", "1")
    assert "failed" in out and "SMTP delivery failed" in out


def test_no_history_yet(capsys: pytest.CaptureFixture[str]) -> None:
    _, out, _ = run(capsys, "history", "--org", "3")
    assert "No alerts yet for Red Centre Community Hub." in out


@pytest.mark.parametrize(
    "args",
    [["preview", "--org", "999"], ["send", "--org", "999"], ["history", "--org", "999"],
     ["history", "--org", "1", "--show", "999"]],
)  # fmt: skip
def test_unknown_ids(capsys: pytest.CaptureFixture[str], args: list[str]) -> None:
    code, _, err = run(capsys, *args)
    assert code == 1 and "No " in err


@pytest.mark.parametrize("args", [[], ["preview"], ["preview", "--org", "1", "--kind", "x"]])
def test_bad_arguments(args: list[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        alerts.main(args)
    assert exit_info.value.code == 2
