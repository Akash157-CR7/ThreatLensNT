"""Create and manage dashboard users. Used by the `python -m app.users` command."""

from datetime import datetime

from email_validator import EmailNotValidError, validate_email
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.passwords import hash_password, needs_rehash, password_problems, verify_password
from app.auth.sessions import end_all_sessions, utc_now
from app.models import Role, User


class UserError(ValueError):
    """A user could not be created or changed; the message is safe to show."""


def normalise_email(email: str) -> str:
    """Validate the address and lowercase it (no DNS lookups: this runs offline)."""
    try:
        return validate_email(email.strip(), check_deliverability=False).normalized.lower()
    except EmailNotValidError as exc:
        raise UserError(f"not a valid email address: {exc}") from exc


def find_user(db: Session, email: str) -> User | None:
    return db.scalar(select(User).where(User.email == email.strip().lower()))


def create_user(db: Session, email: str, password: str, role: Role = Role.ADMIN) -> User:
    """Add a user. The caller commits."""
    address = normalise_email(email)
    if find_user(db, address):
        raise UserError(f"a user with email {address} already exists")
    if problems := password_problems(password, address):
        raise UserError(f"password {', '.join(problems)}")
    user = User(email=address, password_hash=hash_password(password), role=role.value)
    db.add(user)
    db.flush()
    return user


def set_password(db: Session, user: User, password: str) -> None:
    """Change a password and sign the user out everywhere. The caller commits."""
    if problems := password_problems(password, user.email):
        raise UserError(f"password {', '.join(problems)}")
    user.password_hash = hash_password(password)
    end_all_sessions(db, user.id)


def disable_user(db: Session, user: User) -> None:
    """Stop a user signing in and end their sessions. The caller commits."""
    user.is_active = False
    end_all_sessions(db, user.id)


def authenticate(
    db: Session, email: str, password: str, now: datetime | None = None
) -> User | None:
    """The active user with this email and password, or None.

    Always runs one argon2 check, whether or not the email exists.
    """
    user = find_user(db, email)
    ok = verify_password(user.password_hash if user else None, password)
    if not (ok and user and user.is_active):
        return None
    if needs_rehash(user.password_hash):  # parameters were raised since it was hashed
        user.password_hash = hash_password(password)
    user.last_login_at = now or utc_now()
    return user
