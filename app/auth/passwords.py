"""Password hashing with argon2id, and a simple password policy.

argon2-cffi's defaults follow RFC 9106's recommended "low memory" profile. Hashes
include their own parameters and salt, so parameters can be raised later:
`needs_rehash` tells the sign-in code to re-hash with the new ones.
"""

from functools import lru_cache

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

MIN_LENGTH = 12
MAX_LENGTH = 128  # long enough for passphrases, short enough to stop hashing-cost abuse

_hasher = PasswordHasher()


def password_problems(password: str, email: str) -> list[str]:
    """Why a new password is unacceptable; [] if it is fine.

    Length matters most (NIST SP 800-63B), so there are no "must contain a symbol"
    rules. The password may not contain the email's name part.
    """
    problems = []
    if len(password) < MIN_LENGTH:
        problems.append(f"must be at least {MIN_LENGTH} characters")
    if len(password) > MAX_LENGTH:
        problems.append(f"must be at most {MAX_LENGTH} characters")
    if len(set(password)) < 4:
        problems.append("is too repetitive")
    local_part = email.partition("@")[0].casefold()
    if len(local_part) >= 3 and local_part in password.casefold():
        problems.append("must not contain your email address")
    return problems


def hash_password(password: str) -> str:
    return _hasher.hash(password)


@lru_cache
def _dummy_hash() -> str:
    """A real hash of a random-ish string, made once, used when the email is unknown."""
    return _hasher.hash("no user has this password: timing equaliser")


def verify_password(password_hash: str | None, password: str) -> bool:
    """True if the password matches.

    With `password_hash=None` (unknown email) a dummy hash is still checked, so a
    wrong email takes as long as a wrong password and response times can't be used
    to discover which emails have accounts.
    """
    if len(password) > MAX_LENGTH:
        return False
    try:
        return _hasher.verify(password_hash or _dummy_hash(), password) and bool(password_hash)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)
