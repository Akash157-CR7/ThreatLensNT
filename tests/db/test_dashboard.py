"""The dashboard's plain-English views: labels, feed health, attention list, risk bars."""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import update
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.matching.score import Band
from app.matching.store import match_all
from app.models import Alert, FeedRun, Match, Organisation, Threat
from app.web import dashboard
from app.web.dashboard import BusinessHealth, relative_time

NOW = datetime(2026, 12, 1, 3, 0, tzinfo=UTC)  # 12:30 in Darwin


@pytest.mark.parametrize(
    ("ago", "text"),
    [(timedelta(seconds=20), "just now"), (timedelta(minutes=1), "1 minute ago"),
     (timedelta(minutes=5), "5 minutes ago"), (timedelta(hours=1), "1 hour ago"),
     (timedelta(hours=3), "3 hours ago"), (timedelta(hours=26), "yesterday"),
     (timedelta(days=4), "4 days ago"), (timedelta(days=30), "1 Nov 2026")],
)  # fmt: skip
def test_relative_time(ago: timedelta, text: str) -> None:
    assert relative_time(NOW - ago, NOW) == text


def test_relative_time_never() -> None:
    assert relative_time(None) == "never"


def threat(**values: object) -> Threat:
    base = {"source": "cisa_kev", "vendor": "Apple", "product": "Multiple Products",
            "title": "Apple Multiple Products Use-After-Free Vulnerability",
            "description": "x"}  # fmt: skip
    return Threat(**(base | values))


def test_headlines_and_summaries() -> None:
    assert dashboard.threat_headline(threat()) == "several Apple products"
    assert dashboard.threat_summary(threat()).startswith("The flaw is a memory bug")
    asd = threat(source="asd_acsc", vendor=None, product=None, title="Patch now",
                 description="word " * 60)  # fmt: skip
    assert dashboard.threat_headline(asd) == "Patch now"
    summary = dashboard.threat_summary(asd)
    assert summary.endswith("…") and len(summary) <= 160


def test_risk_bar_keeps_tiny_counts_visible_and_fits() -> None:
    health = BusinessHealth(Organisation(name="x"), 3,
                            {Band.CRITICAL: 1, Band.HIGH: 1, Band.MEDIUM: 998})  # fmt: skip
    segments = health.bar()
    assert [s[0] for s in segments] == ["critical", "high", "medium"]
    assert all(width >= 1.4 for _, _, width in segments)
    assert sum(width for _, _, width in segments) == pytest.approx(100)
    assert BusinessHealth(Organisation(name="y"), 0).bar() == []


# ------------------------------------------------------------------ with a database


def run(factory: sessionmaker[Session], source: str, status: str, hours_ago: float,
        **extra: object) -> None:  # fmt: skip
    started = datetime.now(UTC) - timedelta(hours=hours_ago)
    with factory() as db:
        db.add(FeedRun(source=source, status=status, started_at=started, finished_at=started,
                       **extra))  # fmt: skip
        db.commit()


def states(factory: sessionmaker[Session]) -> dict[str, str]:
    with factory() as db:
        return {f.source: f.state for f in dashboard.feed_health(db)}


def test_feed_health_states(session_factory: sessionmaker[Session]) -> None:
    run(session_factory, "cisa_kev", "success", 1)
    run(session_factory, "asd_acsc", "partial", 1, items_invalid=2)
    run(session_factory, "threatfox", "skipped", 1, error="THREATFOX_AUTH_KEY not set")
    assert states(session_factory) == {
        "cisa_kev": "ok", "asd_acsc": "warn", "threatfox": "off", "mitre_attack": "warn",
    }  # fmt: skip
    run(session_factory, "cisa_kev", "failed", 0.5, error="HTTP 503")
    with session_factory() as db:
        kev = next(f for f in dashboard.feed_health(db) if f.source == "cisa_kev")
    assert (kev.state, kev.note) == ("bad", "HTTP 503")


def test_a_feed_that_stopped_updating_is_flagged(session_factory: sessionmaker[Session]) -> None:
    run(session_factory, "asd_acsc", "success", 10)  # ASD should update every 2 hours
    with session_factory() as db:
        asd = next(f for f in dashboard.feed_health(db) if f.source == "asd_acsc")
    assert asd.state == "bad" and asd.note.startswith("No successful update since")


def attention(factory: sessionmaker[Session]) -> list[dashboard.Attention]:
    with factory() as db:
        return dashboard.attention_items(db)


def test_attention_flags_broken_feeds_and_failed_emails(
    matching_db: sessionmaker[Session], settings: Settings
) -> None:
    match_all(matching_db, settings)
    run(matching_db, "cisa_kev", "failed", 1, error="HTTP 503")
    with matching_db() as db:
        db.add(Alert(organisation_id=1, kind="first", status="failed", recipient="a@b.example",
                     subject="s", body_text="t", body_html="h"))  # fmt: skip
        db.commit()
    titles = [a.title for a in attention(matching_db)]
    assert "1 email couldn't be sent" in titles
    assert "Not updating: CISA Known Exploited Vulnerabilities" in titles


def test_attention_falls_back_to_high_risk(
    matching_db: sessionmaker[Session], settings: Settings
) -> None:
    match_all(matching_db, settings)
    with matching_db() as db:  # no critical matches left, only a high one
        db.execute(update(Match).values(score=65))
        db.commit()
    first = attention(matching_db)[0]
    assert (first.tone, first.link) == ("warning", "/threats?tab=high")
    assert first.title.startswith("2 high threats across")


def test_attention_when_all_is_well(matching_db: sessionmaker[Session], settings: Settings) -> None:
    run(matching_db, "cisa_kev", "success", 1)
    run(matching_db, "asd_acsc", "success", 1)
    run(matching_db, "mitre_attack", "success", 1)
    run(matching_db, "threatfox", "skipped", 1)
    items = attention(matching_db)
    assert [i.title for i in items] == ["Threat data is up to date"]
    assert "ThreatFox is off" in items[0].detail
