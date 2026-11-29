"""The alert outbox against real Postgres: first summary, immediate, digest, retries."""

from email.message import EmailMessage

import pytest
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.alerting.mailer import MailError
from app.alerting.store import history, preview, run_alerts
from app.config import Settings
from app.matching.store import match_all
from app.models import Alert, AlertItem, AlertKind, Match, MatchStatus, Organisation, Threat
from tests.db.conftest import add_threat

TOP_END, KATHERINE, RED_CENTRE = 1, 2, 3  # ids of the demo businesses in matching_db


class FakeMailer:
    """Collects messages instead of sending them; can be told to fail."""

    def __init__(self, fail: bool = False) -> None:
        self.sent: list[EmailMessage] = []
        self.fail = fail

    def __call__(self, message: EmailMessage) -> None:
        if self.fail:
            raise MailError("SMTP delivery failed (ConnectionRefusedError)")
        self.sent.append(message)


@pytest.fixture
def db(matching_db: sessionmaker[Session], settings: Settings) -> sessionmaker[Session]:
    """matching_db with matches saved: 4 alertable, 1 needs review (Red Centre)."""
    match_all(matching_db, settings)
    return matching_db


def alerts(db: sessionmaker[Session]) -> list[Alert]:
    with db() as session:
        return list(session.scalars(select(Alert).order_by(Alert.id)))


def items_of(db: sessionmaker[Session], alert_id: int) -> int:
    with db() as session:
        return len(session.scalars(select(AlertItem).where(AlertItem.alert_id == alert_id)).all())


def test_first_run_sends_one_summary_per_business(
    db: sessionmaker[Session], settings: Settings
) -> None:
    mailer = FakeMailer()
    runs = run_alerts(db, settings, mailer)
    assert [(r.created, r.items, r.sent) for r in runs] == [
        (AlertKind.FIRST, 2, 1), (AlertKind.FIRST, 1, 1), (AlertKind.FIRST, 1, 1),
    ]  # fmt: skip
    assert [m["To"] for m in mailer.sent] == [
        "it@topendledger.example", "bookings@katherinerivertrails.example",
        "admin@redcentrehub.example",
    ]  # fmt: skip
    assert all(a.status == "sent" and a.sent_at and a.attempts == 1 for a in alerts(db))


def test_needs_review_is_never_alerted(db: sessionmaker[Session], settings: Settings) -> None:
    run_alerts(db, settings, FakeMailer())
    with db() as session:
        covered = set(session.scalars(select(AlertItem.threat_id)))
        review = session.scalar(select(Match).where(Match.status == "needs_review"))
    assert review is not None and review.threat_id not in covered


def test_second_run_sends_nothing(db: sessionmaker[Session], settings: Settings) -> None:
    run_alerts(db, settings, FakeMailer())
    mailer = FakeMailer()
    runs = run_alerts(db, settings, mailer)
    assert mailer.sent == [] and all(r.created is None for r in runs)


def test_new_high_risk_match_is_sent_immediately(
    db: sessionmaker[Session], settings: Settings
) -> None:
    run_alerts(db, settings, FakeMailer())
    with db() as session:
        add_threat(session, "CVE-2026-0100", "Microsoft", "Windows", days_ago=3)  # scores 70
        session.commit()
    match_all(db, settings)
    mailer = FakeMailer()
    runs = run_alerts(db, settings, mailer)
    assert [(r.created, r.items) for r in runs] == [(AlertKind.IMMEDIATE, 1)] * 3
    assert mailer.sent[0]["Subject"] == (
        "Action needed: 1 urgent security issue for Top End Ledger Co."
    )


def test_lower_risk_match_waits_for_the_digest(
    db: sessionmaker[Session], settings: Settings
) -> None:
    run_alerts(db, settings, FakeMailer())
    with db() as session:
        add_threat(session, "CVE-2020-0200", "Microsoft", "Windows", days_ago=400)  # scores 53
        session.commit()
    match_all(db, settings)
    assert all(r.created is None for r in run_alerts(db, settings, FakeMailer()))

    mailer = FakeMailer()
    runs = run_alerts(db, settings, mailer, kind=AlertKind.DIGEST)
    assert [(r.created, r.items) for r in runs] == [(AlertKind.DIGEST, 1)] * 3
    assert mailer.sent[0]["Subject"].startswith("Weekly security summary for Top End Ledger Co.")
    assert run_alerts(db, settings, FakeMailer(), kind=AlertKind.DIGEST)[0].created is None


def test_confirmed_review_is_alerted_next_time(
    db: sessionmaker[Session], settings: Settings
) -> None:
    run_alerts(db, settings, FakeMailer())
    with db() as session:
        session.execute(
            update(Match).where(Match.status == "needs_review").values(status="confirmed")
        )
        session.commit()
    runs = run_alerts(db, settings, FakeMailer(), kind=AlertKind.DIGEST,
                      organisation_ids=[RED_CENTRE])  # fmt: skip
    assert [(r.created, r.items) for r in runs] == [(AlertKind.DIGEST, 1)]


def test_dismissed_match_is_never_alerted(db: sessionmaker[Session], settings: Settings) -> None:
    with db() as session:
        session.execute(update(Match).values(status=MatchStatus.DISMISSED.value))
        session.commit()
    assert all(r.created is None for r in run_alerts(db, settings, FakeMailer()))


def test_failed_email_is_kept_and_retried(db: sessionmaker[Session], settings: Settings) -> None:
    runs = run_alerts(db, settings, FakeMailer(fail=True), organisation_ids=[TOP_END])
    assert (runs[0].created, runs[0].sent, runs[0].failed) == (AlertKind.FIRST, 0, 1)
    [failed] = alerts(db)
    assert (failed.status, failed.attempts) == ("failed", 1)
    assert "ConnectionRefusedError" in (failed.last_error or "")

    mailer = FakeMailer()
    runs = run_alerts(db, settings, mailer, organisation_ids=[TOP_END])
    assert (runs[0].created, runs[0].sent) == (None, 1)  # same alert, not a new one
    [sent] = alerts(db)
    assert (sent.id, sent.status, sent.attempts, sent.last_error) == (failed.id, "sent", 2, None)
    assert mailer.sent[0]["Subject"] == failed.subject


def test_retries_stop_at_the_limit(
    db: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ALERT_MAX_ATTEMPTS", "1")
    settings = Settings()  # type: ignore[call-arg]
    run_alerts(db, settings, FakeMailer(fail=True), organisation_ids=[TOP_END])
    mailer = FakeMailer()
    run_alerts(db, settings, mailer, organisation_ids=[TOP_END])
    assert mailer.sent == []
    assert alerts(db)[0].status == "failed"


def test_digest_never_skips_the_first_summary(
    db: sessionmaker[Session], settings: Settings
) -> None:
    runs = run_alerts(db, settings, FakeMailer(), kind=AlertKind.DIGEST,
                      organisation_ids=[KATHERINE])  # fmt: skip
    assert runs[0].created is AlertKind.FIRST


def test_the_database_refuses_a_second_alert_for_a_pair(
    db: sessionmaker[Session], settings: Settings
) -> None:
    run_alerts(db, settings, FakeMailer(), organisation_ids=[KATHERINE])
    with db() as session:
        item = session.scalars(select(AlertItem)).one()
        second = Alert(
            organisation_id=KATHERINE, kind="digest", status="pending",
            recipient="x@y.example", subject="s", body_text="t", body_html="h",
        )  # fmt: skip
        second.items = [AlertItem(asset_id=item.asset_id, threat_id=item.threat_id, score=1)]
        session.add(second)
        with pytest.raises(IntegrityError):
            session.commit()


def test_preview_saves_nothing(db: sessionmaker[Session], settings: Settings) -> None:
    with db() as session:
        found = preview(session, TOP_END, settings)
        assert found is not None
        kind, email, items = found
        assert (kind, items) == (AlertKind.FIRST, 2)
        assert "Hello Top End Ledger Co.," in email.text
    assert alerts(db) == []


def test_preview_kinds_after_the_first_summary(
    db: sessionmaker[Session], settings: Settings
) -> None:
    run_alerts(db, settings, FakeMailer(), organisation_ids=[TOP_END])
    with db() as session:
        assert preview(session, TOP_END, settings) is None  # nothing new
        assert preview(session, TOP_END, settings, AlertKind.FIRST) is None  # all covered
        assert preview(session, 999, settings) is None
        add_threat(session, "CVE-2020-0300", "Fortinet", "FortiOS", days_ago=400)
        session.commit()
    match_all(db, settings)
    with db() as session:
        assert preview(session, TOP_END, settings) is None  # 53 < 70: not urgent
        digest = preview(session, TOP_END, settings, AlertKind.DIGEST)
        assert digest is not None and digest[0] is AlertKind.DIGEST


def test_history_lists_alerts_newest_first(db: sessionmaker[Session], settings: Settings) -> None:
    run_alerts(db, settings, FakeMailer(fail=True), organisation_ids=[TOP_END])
    run_alerts(db, settings, FakeMailer(), organisation_ids=[TOP_END])
    with db() as session:
        rows = history(session, TOP_END)
    assert [(a.kind, a.status, count) for a, count in rows] == [("first", "sent", 2)]


def test_unknown_organisation_is_skipped(db: sessionmaker[Session], settings: Settings) -> None:
    runs = run_alerts(db, settings, FakeMailer(), organisation_ids=[999])
    assert runs[0].created is None


def test_deleting_a_business_deletes_its_alerts(
    db: sessionmaker[Session], settings: Settings
) -> None:
    run_alerts(db, settings, FakeMailer())
    with db() as session:
        session.delete(session.get(Organisation, TOP_END))
        session.commit()
    assert len(alerts(db)) == 2


def test_deleting_a_threat_keeps_the_sent_email(
    db: sessionmaker[Session], settings: Settings
) -> None:
    """A deleted threat takes its alert_items with it; the sent email stays in history."""
    run_alerts(db, settings, FakeMailer(), organisation_ids=[TOP_END])
    with db() as session:
        session.delete(session.scalar(select(Threat).where(Threat.external_id == "CVE-2026-0002")))
        session.commit()
    assert len(alerts(db)) == 1
    assert items_of(db, alerts(db)[0].id) == 1
