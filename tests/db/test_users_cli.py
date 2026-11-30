"""`python -m app.users`: passwords come from a hidden prompt (faked here)."""

from collections.abc import Iterator

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app import users
from app.auth.sessions import start_session
from app.models import User, UserSession
from tests.db.web import PASSWORD


@pytest.fixture(autouse=True)
def wired(monkeypatch: pytest.MonkeyPatch, session_factory: sessionmaker[Session]) -> None:
    monkeypatch.setattr(users, "get_session_factory", lambda: session_factory)


def typed(monkeypatch: pytest.MonkeyPatch, *entries: str) -> None:
    answers: Iterator[str] = iter(entries)
    monkeypatch.setattr(users.getpass, "getpass", lambda _prompt: next(answers))


def run(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, str, str]:
    code = users.main(list(args))
    out, err = capsys.readouterr()
    return code, out, err


def test_create_list_and_manage_a_user(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    session_factory: sessionmaker[Session],
) -> None:  # fmt: skip
    assert "No users yet" in run(capsys, "list")[1]
    typed(monkeypatch, PASSWORD, PASSWORD)
    code, out, _ = run(capsys, "create", "--email", "Owner@Acme.Example", "--role", "viewer")
    assert code == 0 and "Created viewer owner@acme.example" in out
    with session_factory() as db:
        user = db.scalars(select(User)).one()
        assert user.password_hash.startswith("$argon2id$") and PASSWORD not in user.password_hash
        start_session(db, user)
        db.commit()
    assert "owner@acme.example  viewer" in run(capsys, "list")[1]

    typed(monkeypatch, "brand-new-passphrase-7", "brand-new-passphrase-7")
    assert run(capsys, "password", "--email", "owner@acme.example")[0] == 0
    with session_factory() as db:
        assert db.scalars(select(UserSession)).all() == []  # signed out everywhere

    code, out, _ = run(capsys, "disable", "--email", "owner@acme.example")
    assert code == 0 and "Disabled" in out
    assert "owner@acme.example  viewer  no" in run(capsys, "list")[1]


@pytest.mark.parametrize(
    ("entries", "args", "problem"),
    [
        (("short", "short"), ["create", "--email", "a@acme.example"], "at least 12"),
        ((PASSWORD, "different-entry-123"), ["create", "--email", "a@acme.example"], "match"),
        ((PASSWORD, PASSWORD), ["create", "--email", "not-an-email"], "valid email"),
        ((), ["disable", "--email", "nobody@acme.example"], "no user"),
    ],
)
def test_refusals(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    entries: tuple[str, ...], args: list[str], problem: str,
) -> None:  # fmt: skip
    typed(monkeypatch, *entries)
    code, _, err = run(capsys, *args)
    assert code == 1 and problem in err


def test_duplicate_user_is_refused(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    typed(monkeypatch, PASSWORD, PASSWORD, PASSWORD, PASSWORD)
    run(capsys, "create", "--email", "a@acme.example")
    code, _, err = run(capsys, "create", "--email", "A@acme.example")
    assert code == 1 and "already exists" in err
