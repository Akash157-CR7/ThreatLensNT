"""`python -m app.demo`: one-command setup, reset, the live-demo tip, demo password."""

import io
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app import demo
from app.auth.users import UserError, find_user
from app.config import Settings
from app.models import Asset, FeedRun, Match, Organisation
from tests.db.conftest import add_threat
from tests.db.web import PASSWORD


class Outbox:
    sent: list[EmailMessage] = []  # noqa: RUF012 - reset by the fixture

    def __init__(self, _settings: Settings) -> None: ...

    def __call__(self, message: EmailMessage) -> None:
        Outbox.sent.append(message)


@pytest.fixture(autouse=True)
def wired(monkeypatch: pytest.MonkeyPatch, session_factory: sessionmaker[Session]) -> None:
    Outbox.sent = []
    monkeypatch.setattr(demo, "SmtpMailer", Outbox)
    monkeypatch.setattr(demo, "get_session_factory", lambda: session_factory)
    monkeypatch.setattr(demo, "run_named", lambda *_a: pytest.fail("must not hit the network"))


def fresh_kev_run(factory: sessionmaker[Session], hours_ago: float = 1) -> None:
    finished = datetime.now(UTC) - timedelta(hours=hours_ago)
    with factory() as db:
        db.add(FeedRun(source="cisa_kev", status="success", started_at=finished,
                       finished_at=finished))  # fmt: skip
        db.commit()


def test_feeds_are_fresh(session_factory: sessionmaker[Session]) -> None:
    assert not demo.feeds_are_fresh(session_factory)
    fresh_kev_run(session_factory, hours_ago=7)
    assert not demo.feeds_are_fresh(session_factory)
    fresh_kev_run(session_factory, hours_ago=1)
    assert demo.feeds_are_fresh(session_factory)


def test_stale_feeds_are_collected(
    session_factory: sessionmaker[Session], settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    called: list[list[str]] = []
    monkeypatch.setattr(demo, "run_named", lambda names, _s: called.append(names) or [])
    assert demo.collect_if_stale(session_factory, settings) == "Feeds: ."
    assert called == [["kev", "asd", "threatfox"]]


def test_setup_is_complete_and_safe_to_repeat(
    session_factory: sessionmaker[Session], settings: Settings
) -> None:
    fresh_kev_run(session_factory)
    with session_factory() as db:
        add_threat(db, "CVE-2026-0001", "Microsoft", "Office", ransomware=True)
        db.commit()
    lines = demo.setup(session_factory, settings)
    assert lines == [
        "Demo businesses: 3 created (3 fictional NT businesses).",
        f"Feeds: collected in the last {demo.FRESH_HOURS} hours, not downloading again.",
        "Matching: 3 matches, 0 need review.",
        "Emails sent to Mailpit: 3.",
    ]
    again = demo.setup(session_factory, settings)
    assert again[0].startswith("Demo businesses: 0 created")
    assert again[3] == "Emails sent to Mailpit: 0."  # nothing new to say


def test_demo_login_is_created_once(
    session_factory: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert not demo.demo_login_exists(session_factory)
    monkeypatch.setattr("sys.stdin", io.StringIO(PASSWORD + "\n"))
    demo.store_demo_login(session_factory)
    assert demo.demo_login_exists(session_factory)
    with session_factory() as db:
        user = find_user(db, demo.DEMO_EMAIL)
        assert user is not None and user.is_admin


def test_reset_starts_the_demo_again_and_keeps_real_data(
    session_factory: sessionmaker[Session], settings: Settings
) -> None:
    fresh_kev_run(session_factory)
    with session_factory() as db:
        add_threat(db, "CVE-2026-0001", "Microsoft", "Office")
        db.add(Organisation(name="Real Biz", sector="Retail", town="Darwin",
                            contact_email="it@realbiz.example"))  # fmt: skip
        db.commit()
    demo.setup(session_factory, settings)
    with session_factory() as db:
        for match in db.scalars(select(Match)):
            match.status = "dismissed"
        db.commit()
    with session_factory() as db:
        before = {o.name: o.id for o in db.scalars(select(Organisation))}
        db.add(Asset(organisation_id=before["Top End Ledger Co."], vendor="Live",
                     product="Added During Demo"))  # fmt: skip
        db.commit()
    Outbox.sent = []
    lines = demo.reset(session_factory, settings)
    assert lines == [
        "Cleared 3 matches and 3 alerts; demo businesses restored.",
        "Matching: 3 matches.",
        "First-summary emails sent to Mailpit: 3.",
        "Real organisations untouched: 1.",
    ]
    with session_factory() as db:
        assert {m.status for m in db.scalars(select(Match))} == {"matched"}
        assert {o.name: o.id for o in db.scalars(select(Organisation))} == before  # same ids
        assert db.scalar(select(Asset).where(Asset.vendor == "Live")) is None


def test_tip_is_a_new_product_from_recent_kev(
    session_factory: sessionmaker[Session],
) -> None:
    demo.load_demo_data(session_factory)
    with session_factory() as db:
        add_threat(db, "CVE-2026-0010", "Microsoft", "Windows", days_ago=1)  # demo runs it
        add_threat(db, "CVE-2026-0011", "Fortinet", "Multiple Products", days_ago=1)
        add_threat(db, "CVE-2026-0012", "Ivanti", "Connect Secure", days_ago=5)
        add_threat(db, "CVE-2026-0013", "Citrix", "NetScaler ADC", days_ago=60)  # too old
        db.commit()
        tip = demo.demo_tip(db)
    assert tip is not None and (tip.vendor, tip.product, tip.cve) == (
        "Ivanti", "Connect Secure", "CVE-2026-0012",
    )  # fmt: skip
    text = demo.describe_tip(tip)
    assert "Vendor:  Ivanti" in text and "Product: Connect Secure" in text
    assert "make alerts" in text


def test_ransomware_tip_comes_first(session_factory: sessionmaker[Session]) -> None:
    with session_factory() as db:
        add_threat(db, "CVE-2026-0020", "Ivanti", "Connect Secure", days_ago=1)
        add_threat(db, "CVE-2026-0021", "Citrix", "NetScaler ADC", days_ago=9, ransomware=True)
        db.commit()
        tip = demo.demo_tip(db)
    assert tip is not None and tip.cve == "CVE-2026-0021"
    assert "Ransomware gangs use it" in demo.describe_tip(tip)


def test_no_tip(session_factory: sessionmaker[Session]) -> None:
    with session_factory() as db:
        assert demo.demo_tip(db) is None
    assert "No new KEV product" in demo.describe_tip(None)


def test_demo_password(
    session_factory: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(UserError, match="no demo login"):
        demo.set_demo_password(session_factory)
    monkeypatch.setattr("sys.stdin", io.StringIO(PASSWORD + "\n"))
    demo.store_demo_login(session_factory)
    with session_factory() as db:
        before = find_user(db, demo.DEMO_EMAIL).password_hash  # type: ignore[union-attr]
    monkeypatch.setattr("sys.stdin", io.StringIO("another-long-pass-42\n"))
    demo.set_demo_password(session_factory)
    with session_factory() as db:
        assert find_user(db, demo.DEMO_EMAIL).password_hash != before  # type: ignore[union-attr]


# ------------------------------------------------------------------ the command


def run(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, *args: str,
        stdin: str = "") -> tuple[int, str, str]:  # fmt: skip
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    code = demo.main(list(args))
    out, err = capsys.readouterr()
    return code, out, err


def test_main_setup_and_tip(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch,
    session_factory: sessionmaker[Session],
) -> None:  # fmt: skip
    fresh_kev_run(session_factory)
    code, out, _ = run(capsys, monkeypatch, "setup", stdin=PASSWORD + "\n")
    assert code == 0 and "Demo login demo@threatlens.example: created." in out
    assert PASSWORD not in out  # the password is never printed by the container
    code, out, _ = run(capsys, monkeypatch, "setup", stdin="")  # no password needed now
    assert code == 0 and "Demo login demo@threatlens.example: already exists." in out
    assert "No new KEV product" in run(capsys, monkeypatch, "tip")[1]
    code, out, _ = run(capsys, monkeypatch, "password", stdin="brand-new-pass-1234\n")
    assert code == 0 and "New password set" in out
    assert run(capsys, monkeypatch, "reset")[0] == 0


def test_main_refusals(capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    code, _, err = run(capsys, monkeypatch, "setup", stdin="")
    assert code == 1 and "standard input" in err
    code, _, err = run(capsys, monkeypatch, "password", stdin="short\n")
    assert code == 1 and "Refused" in err
    monkeypatch.setenv("ENVIRONMENT", "production")
    monkeypatch.setenv("DB_APP_PASSWORD", "a-real-password")
    monkeypatch.setenv("DB_OWNER_PASSWORD", "another-real-password")
    monkeypatch.setattr(demo, "get_settings", lambda: Settings())  # type: ignore[call-arg]
    code, _, err = run(capsys, monkeypatch, "setup", stdin=PASSWORD)
    assert code == 1 and "production" in err
