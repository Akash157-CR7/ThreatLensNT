"""`python -m app.match`, end to end against the test database."""

import pytest
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session, sessionmaker

from app import match
from app.models import Match, Threat


@pytest.fixture(autouse=True)
def use_test_database(monkeypatch: pytest.MonkeyPatch, matching_db: sessionmaker[Session]) -> None:
    monkeypatch.setattr(match, "get_session_factory", lambda: matching_db)


def run(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str, str]:
    code = match.main(list(args))
    out, err = capsys.readouterr()
    return code, out, err


def saved(matching_db: sessionmaker[Session]) -> int:
    with matching_db() as session:
        return session.scalar(select(func.count()).select_from(Match)) or 0


def test_dry_run_shows_matches_and_saves_nothing(
    capsys: pytest.CaptureFixture[str],
    matching_db: sessionmaker[Session],
) -> None:
    code, out, _ = run(capsys, "--org", "3", "--dry-run")
    assert code == 0
    assert "Red Centre Community Hub (Alice Springs)  [fictional demo business]" in out
    assert "Dry run: nothing was saved." in out
    assert "2 matches: 1 critical, 1 high, 0 medium, 0 low; 1 need review." in out
    assert "CVE-2026-0001" in out and "exact 100%" in out
    assert "fuzzy 89%" in out and "needs_review" in out
    assert "Versions are not checked" in out
    assert saved(matching_db) == 0


def test_saving_one_organisation(
    capsys: pytest.CaptureFixture[str],
    matching_db: sessionmaker[Session],
) -> None:
    code, out, _ = run(capsys, "--org", "1")
    assert code == 0
    assert "Saved: 2 new, 0 updated, 0 unchanged, 0 removed." in out
    assert saved(matching_db) == 2
    _, out, _ = run(capsys, "--org", "1")
    assert "Saved: 0 new, 0 updated, 2 unchanged, 0 removed." in out


def test_status_filter_and_limit(capsys: pytest.CaptureFixture[str]) -> None:
    _, out, _ = run(capsys, "--org", "3", "--dry-run", "--status", "needs_review")
    assert "CVE-2026-0003" in out and "CVE-2026-0001" not in out
    _, out, _ = run(capsys, "--org", "3", "--dry-run", "--limit", "1")
    assert "... and 1 more (use --limit 0 to show all)" in out
    _, out, _ = run(capsys, "--org", "3", "--dry-run", "--limit", "0")
    assert "more (use --limit 0" not in out


def test_all_organisations(
    capsys: pytest.CaptureFixture[str],
    matching_db: sessionmaker[Session],
) -> None:
    code, out, _ = run(capsys, "--all")
    assert code == 0
    assert "Top End Ledger Co." in out and "Red Centre Community Hub" in out
    assert saved(matching_db) == 5


def test_unknown_organisation(capsys: pytest.CaptureFixture[str]) -> None:
    code, _, err = run(capsys, "--org", "999")
    assert code == 1
    assert "No organisation with id 999." in err


def test_no_threats_yet(
    capsys: pytest.CaptureFixture[str],
    matching_db: sessionmaker[Session],
) -> None:
    with matching_db() as session:
        session.execute(delete(Threat))
        session.commit()
    _, out, _ = run(capsys, "--org", "1")
    assert "No threats collected yet. Run: make collect" in out


@pytest.mark.parametrize(
    "args",
    [[], ["--org", "1", "--all"], ["--all", "--dry-run"], ["--org", "1", "--limit", "-1"],
     ["--org", "x"], ["--org", "1", "--status", "maybe"]],
)  # fmt: skip
def test_bad_arguments(capsys: pytest.CaptureFixture[str], args: list[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        match.main(args)
    assert exit_info.value.code == 2
