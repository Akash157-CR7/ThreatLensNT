"""Daily data retention: old IOCs, feed runs, sessions and sign-in attempts go."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app.auth.sessions import start_session
from app.auth.users import create_user
from app.config import Settings
from app.models import FeedRun, Ioc, LoginAttempt, UserSession
from app.retention import purge_old_data
from tests.db.web import PASSWORD

NOW = datetime(2026, 11, 30, tzinfo=UTC)


def days_ago(days: int) -> datetime:
    return NOW - timedelta(days=days)


def count(db: Session, model: type) -> int:
    return db.scalar(select(func.count()).select_from(model)) or 0


def test_purges_only_what_is_past_retention(
    session_factory: sessionmaker[Session], settings: Settings
) -> None:
    with session_factory() as db:
        for n, (first, last) in enumerate([(300, 250), (300, 10), (200, None), (5, None)]):
            db.add(Ioc(source="threatfox", external_id=str(n), ioc=f"x{n}.example",
                       ioc_type="domain", threat_type="botnet_cc", confidence_level=50,
                       first_seen_at=days_ago(first),
                       last_seen_at=days_ago(last) if last is not None else None,
                       raw={}, content_hash="h"))  # fmt: skip
        for source, age in [("cisa_kev", 400), ("cisa_kev", 300), ("cisa_kev", 1),
                            ("asd_acsc", 500)]:  # fmt: skip
            db.add(FeedRun(source=source, status="success", started_at=days_ago(age)))
        user = create_user(db, "a@threatlens.example", PASSWORD)
        start_session(db, user)
        db.add(LoginAttempt(email="a", ip="1", succeeded=False, created_at=days_ago(2)))
        db.add(LoginAttempt(email="a", ip="1", succeeded=False, created_at=NOW))
        db.commit()
        db.query(UserSession).update({"last_seen_at": days_ago(1)})
        db.commit()

    purged = purge_old_data(session_factory, settings, NOW)

    # IOC 0 last seen 250 days ago and IOC 2 first seen 200 days ago (never again) go.
    assert (purged.iocs, purged.feed_runs, purged.sessions, purged.login_attempts) == (2, 2, 1, 1)
    with session_factory() as db:
        assert sorted(db.scalars(select(Ioc.external_id))) == ["1", "3"]
        # the old kev runs go; asd_acsc's only run is kept even though it is old
        remaining = sorted(db.execute(select(FeedRun.source, FeedRun.started_at)).all())
        assert [s for s, _ in remaining] == ["asd_acsc", "cisa_kev"]
        assert count(db, UserSession) == 0 and count(db, LoginAttempt) == 1


def test_nothing_to_purge(session_factory: sessionmaker[Session], settings: Settings) -> None:
    purged = purge_old_data(session_factory, settings)
    assert (purged.iocs, purged.feed_runs, purged.sessions, purged.login_attempts) == (0, 0, 0, 0)
