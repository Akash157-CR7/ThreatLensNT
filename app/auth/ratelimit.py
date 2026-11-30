"""Sign-in rate limiting, stored in the database (no extra service needed).

Within `LOGIN_WINDOW_MINUTES`, sign-in is refused after `LOGIN_MAX_FAILURES` failures
for one email (counting only failures since that email's last success) or
`LOGIN_MAX_FAILURES_PER_IP` failures from one IP address.

The per-email limit means an attacker can lock someone out for up to one window. That
is the usual trade-off, and the lock lifts by itself.
"""

from datetime import datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.auth.sessions import utc_now
from app.config import Settings
from app.models import LoginAttempt

KEEP_ATTEMPTS = timedelta(days=1)


def is_locked_out(
    db: Session, email: str, ip: str, settings: Settings, now: datetime | None = None
) -> bool:
    """True if this email or IP address has failed too often recently."""
    start = (now or utc_now()) - timedelta(minutes=settings.login_window_minutes)
    last_success = db.scalar(
        select(func.max(LoginAttempt.created_at)).where(
            LoginAttempt.email == email, LoginAttempt.succeeded, LoginAttempt.created_at >= start
        )
    )
    email_failures = db.scalar(
        select(func.count()).select_from(LoginAttempt).where(
            LoginAttempt.email == email, ~LoginAttempt.succeeded,
            LoginAttempt.created_at >= max(start, last_success or start),
        )
    ) or 0  # fmt: skip
    ip_failures = db.scalar(
        select(func.count()).select_from(LoginAttempt).where(
            LoginAttempt.ip == ip, ~LoginAttempt.succeeded, LoginAttempt.created_at >= start
        )
    ) or 0  # fmt: skip
    return (
        email_failures >= settings.login_max_failures
        or ip_failures >= settings.login_max_failures_per_ip
    )


def record_attempt(
    db: Session, email: str, ip: str, succeeded: bool, now: datetime | None = None
) -> None:
    """Remember one attempt, and forget attempts older than a day. The caller commits."""
    now = now or utc_now()
    db.add(LoginAttempt(email=email[:320], ip=ip[:45], succeeded=succeeded, created_at=now))
    db.execute(delete(LoginAttempt).where(LoginAttempt.created_at < now - KEEP_ATTEMPTS))
