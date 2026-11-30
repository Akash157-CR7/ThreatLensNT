"""Password policy and argon2 hashing."""

import pytest

from app.auth.passwords import (
    MAX_LENGTH,
    hash_password,
    needs_rehash,
    password_problems,
    verify_password,
)

GOOD = "tropical-thunderstorm-41"


def test_good_password_passes() -> None:
    assert password_problems(GOOD, "owner@acme.example") == []


@pytest.mark.parametrize(
    ("password", "problem"),
    [
        ("short", "at least 12"),
        ("x" * (MAX_LENGTH + 1), "at most 128"),
        ("aaaaaaaaaaaaaa", "too repetitive"),
        ("owner-is-the-best-1", "email"),
    ],
)
def test_bad_passwords(password: str, problem: str) -> None:
    assert any(problem in p for p in password_problems(password, "owner@acme.example"))


def test_hash_is_argon2id_and_salted() -> None:
    first, second = hash_password(GOOD), hash_password(GOOD)
    assert first.startswith("$argon2id$")
    assert first != second  # a fresh random salt every time
    assert GOOD not in first


def test_verify() -> None:
    stored = hash_password(GOOD)
    assert verify_password(stored, GOOD)
    assert not verify_password(stored, GOOD + "x")
    assert not verify_password(stored, "x" * (MAX_LENGTH + 1))
    assert not verify_password("not-a-hash", GOOD)


def test_unknown_user_still_checks_a_hash_and_fails() -> None:
    assert verify_password(None, GOOD) is False
    assert verify_password(None, "no user has this password: timing equaliser") is False


def test_current_hashes_do_not_need_rehashing() -> None:
    assert needs_rehash(hash_password(GOOD)) is False
    weak = "$argon2id$v=19$m=8,t=1,p=1$c29tZXNhbHQ$Kj2xqQbBXbYH7zhW2Vrj9w"
    assert needs_rehash(weak) is True
