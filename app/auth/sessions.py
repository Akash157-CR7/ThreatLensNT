"""Server-side sessions for the dashboard.

The browser's cookie holds a random 256-bit token. The database stores only the
token's SHA-256 hash (fast is fine here: the token is random, not a guessable
password), so someone with a copy of the database still can't sign in.

A session ends after `SESSION_IDLE_MINUTES` without a request, or `SESSION_MAX_HOURS`
after sign-in, whichever comes first. Each sign-in creates a new token, so a token
planted before sign-in ("session fixation") is worthless.
"""

import hashlib
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, or_, select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models import User, UserSession

COOKIE_NAME = "threatlens_session"
TOUCH_EVERY = timedelta(seconds=60)  # don't write last_seen_at on every single request


def cookie_name(settings: Settings) -> str:
    """`__Host-` makes browsers insist on Secure, path=/ and no Domain (production)."""
    return f"__Host-{COOKIE_NAME}" if settings.secure_cookies() else COOKIE_NAME


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def utc_now() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class SignedIn:
    """The user behind a request, and their session's CSRF token."""

    user: User
    session_id: int
    csrf_token: str


def start_session(db: Session, user: User) -> str:
    """Create a session and return the token for the cookie. The caller commits."""
    token = secrets.token_urlsafe(32)
    db.add(UserSession(user_id=user.id, token_hash=hash_token(token),
                       csrf_token=secrets.token_hex(32)))  # fmt: skip
    return token


def _expired(row: UserSession, settings: Settings, now: datetime) -> bool:
    idle = now - row.last_seen_at > timedelta(minutes=settings.session_idle_minutes)
    too_old = now - row.created_at > timedelta(hours=settings.session_max_hours)
    return idle or too_old


def resume_session(
    db: Session, token: str | None, settings: Settings, now: datetime | None = None
) -> SignedIn | None:
    """The signed-in user for a cookie token, or None. Expired sessions are deleted.

    The caller commits (to save the updated last_seen_at or the deletion).
    """
    if not token or len(token) > 100:
        return None
    now = now or utc_now()
    row = db.scalar(select(UserSession).where(UserSession.token_hash == hash_token(token)))
    if row is None:
        return None
    user = db.get(User, row.user_id)
    if user is None or not user.is_active or _expired(row, settings, now):
        db.delete(row)
        return None
    if now - row.last_seen_at > TOUCH_EVERY:
        row.last_seen_at = now
    return SignedIn(user, row.id, row.csrf_token)


def end_session(db: Session, token: str | None) -> None:
    """Sign out: delete the session, so the token stops working everywhere."""
    if token:
        db.execute(delete(UserSession).where(UserSession.token_hash == hash_token(token)))


def end_all_sessions(db: Session, user_id: int) -> int:
    """Sign a user out everywhere (e.g. after disabling them or a password change)."""
    result = db.execute(delete(UserSession).where(UserSession.user_id == user_id))
    return result.rowcount or 0


def delete_expired_sessions(db: Session, settings: Settings, now: datetime | None = None) -> int:
    now = now or utc_now()
    idle_cutoff = now - timedelta(minutes=settings.session_idle_minutes)
    age_cutoff = now - timedelta(hours=settings.session_max_hours)
    result = db.execute(
        delete(UserSession).where(
            or_(UserSession.last_seen_at < idle_cutoff, UserSession.created_at < age_cutoff)
        )
    )
    return result.rowcount or 0
