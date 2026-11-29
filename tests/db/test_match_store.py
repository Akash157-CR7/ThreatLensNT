"""Saving matches: counts, idempotent re-runs, people's decisions, cascades, scores."""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.matching.store import build_matcher, compute_matches, match_all, match_organisation
from app.models import Match, MatchStatus, Organisation, Threat

TODAY = datetime.now(UTC).date()


def org_id(session: Session, name: str) -> int:
    found = session.scalar(select(Organisation.id).where(Organisation.name == name))
    assert found is not None
    return found


def stored(session: Session) -> dict[tuple[str, str], Match]:
    """Matches keyed by (organisation name, threat external id)."""
    rows = session.execute(
        select(Organisation.name, Threat.external_id, Match)
        .join(Organisation, Match.organisation_id == Organisation.id)
        .join(Threat, Match.threat_id == Threat.id)
    )
    return {(name, external_id): match for name, external_id, match in rows}


def test_first_run_saves_scored_matches(
    matching_db: sessionmaker[Session], settings: Settings
) -> None:
    summaries = match_all(matching_db, settings)
    counts = [(s.total, s.new, s.needs_review) for s in summaries]
    assert counts == [(2, 2, 0), (1, 1, 0), (2, 2, 1)]

    with matching_db() as session:
        rows = stored(session)
    assert set(rows) == {
        ("Top End Ledger Co.", "CVE-2026-0001"),
        ("Top End Ledger Co.", "CVE-2026-0002"),
        ("Katherine River Trails", "CVE-2026-0001"),
        ("Red Centre Community Hub", "CVE-2026-0001"),
        ("Red Centre Community Hub", "CVE-2026-0003"),
    }
    office = rows["Top End Ledger Co.", "CVE-2026-0001"]
    assert (office.method, office.status, office.score) == ("exact", "matched", 95)
    assert rows["Top End Ledger Co.", "CVE-2026-0002"].score == 53  # old, no ransomware
    review = rows["Red Centre Community Hub", "CVE-2026-0003"]
    assert (review.method, review.status) == ("fuzzy", "needs_review")
    assert "89% similar" in review.reason


def test_second_run_changes_nothing(matching_db: sessionmaker[Session], settings: Settings) -> None:
    match_all(matching_db, settings)
    with matching_db() as session:
        before = {key: (m.id, m.first_matched_at) for key, m in stored(session).items()}
    summaries = match_all(matching_db, settings)
    assert sum(s.new + s.updated + s.removed for s in summaries) == 0
    assert sum(s.unchanged for s in summaries) == 5
    with matching_db() as session:
        after = {key: (m.id, m.first_matched_at) for key, m in stored(session).items()}
    assert after == before  # same rows, same ids, same first-seen times


def test_stale_unreviewed_match_is_removed(
    matching_db: sessionmaker[Session], settings: Settings
) -> None:
    match_all(matching_db, settings)
    with matching_db() as session:
        session.execute(
            update(Threat).where(Threat.external_id == "CVE-2026-0002").values(product="FortiWeb")
        )
        session.commit()
    summaries = match_all(matching_db, settings)
    assert summaries[0].removed == 1
    with matching_db() as session:
        assert ("Top End Ledger Co.", "CVE-2026-0002") not in stored(session)


@pytest.mark.parametrize("decision", [MatchStatus.DISMISSED, MatchStatus.CONFIRMED])
def test_peoples_decisions_survive_re_runs(
    matching_db: sessionmaker[Session], settings: Settings, decision: MatchStatus
) -> None:
    match_all(matching_db, settings)
    key = ("Red Centre Community Hub", "CVE-2026-0003")
    with matching_db() as session:
        stored(session)[key].status = decision
        session.commit()

    match_all(matching_db, settings)  # still found: the decision wins over "needs_review"
    with matching_db() as session:
        assert stored(session)[key].status == decision
        session.execute(
            update(Threat).where(Threat.external_id == "CVE-2026-0003").values(product="Other")
        )
        session.commit()

    summaries = match_all(matching_db, settings)  # no longer found: still kept
    assert summaries[2].removed == 0
    with matching_db() as session:
        assert stored(session)[key].status == decision


def test_scores_are_refreshed_as_threats_age(
    matching_db: sessionmaker[Session], settings: Settings
) -> None:
    match_all(matching_db, settings)
    later = TODAY + timedelta(days=60)  # the Office threat is now 70 days old: 20 -> 15
    with matching_db() as session, session.begin():
        top_end = org_id(session, "Top End Ledger Co.")
        summary = match_organisation(session, top_end, build_matcher(session, settings), later)
    assert (summary.updated, summary.unchanged) == (1, 1)
    with matching_db() as session:
        assert stored(session)["Top End Ledger Co.", "CVE-2026-0001"].score == 90


def test_dry_run_saves_nothing(matching_db: sessionmaker[Session], settings: Settings) -> None:
    with matching_db() as session:
        scored = compute_matches(
            session, org_id(session, "Red Centre Community Hub"), build_matcher(session, settings)
        )
        assert [m.threat.external_id for m in scored] == ["CVE-2026-0001", "CVE-2026-0003"]
        assert session.scalars(select(Match)).first() is None


def test_only_the_given_organisations(
    matching_db: sessionmaker[Session], settings: Settings
) -> None:
    with matching_db() as session:
        katherine = org_id(session, "Katherine River Trails")
    summaries = match_all(matching_db, settings, [katherine])
    assert [s.organisation_id for s in summaries] == [katherine]


def test_deleting_an_organisation_deletes_its_matches(
    matching_db: sessionmaker[Session], settings: Settings
) -> None:
    match_all(matching_db, settings)
    with matching_db() as session:
        session.delete(session.get(Organisation, org_id(session, "Top End Ledger Co.")))
        session.commit()
        assert len(stored(session)) == 3


def test_deleting_a_threat_deletes_its_matches(
    matching_db: sessionmaker[Session], settings: Settings
) -> None:
    match_all(matching_db, settings)
    with matching_db() as session:
        threat = session.scalar(select(Threat).where(Threat.external_id == "CVE-2026-0001"))
        session.delete(threat)
        session.commit()
        assert len(stored(session)) == 2


def test_database_rejects_an_unknown_status(
    matching_db: sessionmaker[Session], settings: Settings
) -> None:
    match_all(matching_db, settings)
    with matching_db() as session:
        next(iter(stored(session).values())).status = "maybe"
        with pytest.raises(IntegrityError):
            session.commit()


def test_today_defaults_to_now(matching_db: sessionmaker[Session], settings: Settings) -> None:
    with matching_db() as session:
        scored = compute_matches(
            session, org_id(session, "Top End Ledger Co."), build_matcher(session, settings)
        )
    assert scored[0].score == 95 and scored[0].band == "critical"
