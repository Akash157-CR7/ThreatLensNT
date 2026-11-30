"""Check a password against Have I Been Pwned's Pwned Passwords list.

Uses the free "range" API (k-anonymity, no key needed):
https://haveibeenpwned.com/API/v3#PwnedPasswords (checked 2026-11-30).
Only the first 5 hex characters of the password's SHA-1 hash are sent. The service
answers with every hash suffix sharing that prefix (several hundred), and the match
is done here, so neither the password nor its full hash ever leaves this computer.
"Add-Padding" makes every answer a similar size, so even the response length reveals
nothing. SHA-1 is what the API uses; it is a lookup key here, not password storage.
"""

import hashlib

import httpx2

from app.collectors.http import RetryPolicy, fetch_bytes

MAX_RESPONSE = 2_000_000  # a padded answer is about 30 KB


def sha1_hex(password: str) -> str:
    """The SHA-1 hex digest that the Pwned Passwords API is keyed on.

    Not password storage (that is argon2id, app/auth/passwords.py): SHA-1 is the
    API's required lookup format, and only its first 5 characters are sent. CodeQL's
    "weak hashing of sensitive data" alert on this line was dismissed for that reason.
    """
    return hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()


def breach_count(password: str, client: httpx2.Client, base_url: str) -> int:
    """How many times this password appears in known breaches (0 if never).

    Raises FetchError if the service can't be reached; the caller decides what to do.
    """
    digest = sha1_hex(password)
    prefix, suffix = digest[:5], digest[5:]
    body = fetch_bytes(
        client, f"{base_url}{prefix}", max_bytes=MAX_RESPONSE,
        headers={"Add-Padding": "true"}, policy=RetryPolicy(max_attempts=2),
    )  # fmt: skip
    for line in body.decode("ascii", errors="replace").splitlines():
        candidate, _, count = line.partition(":")
        if candidate.strip().upper() == suffix:
            return int(count) if count.strip().isdigit() else 1
    return 0
