"""FastAPI dependencies shared by the dashboard routes: database, sign-in, CSRF.

Every page depends on `signed_in` (or `admin`), so nothing is reachable without a
valid session. Every POST also depends on `csrf_checked`.
"""

import hmac
from collections.abc import Iterator
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import Depends, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from app.auth.sessions import SignedIn, cookie_name, resume_session
from app.config import Settings, get_settings
from app.db import get_session_factory
from app.models import Match, MatchStatus

CSRF_HEADER = "X-CSRF-Token"
CSRF_FIELD = "csrf_token"


class NotSignedInError(Exception):
    """No valid session: the user is sent to the sign-in page."""


class ForbiddenError(Exception):
    """Signed in, but not allowed (e.g. a viewer trying to edit)."""


class CsrfError(Exception):
    """A state-changing request without a valid CSRF token or from another site."""


def settings_dep() -> Settings:
    return get_settings()


def session_factory() -> sessionmaker[Session]:
    """Overridden in tests to point at the test database."""
    return get_session_factory()


def db_session(
    factory: Annotated[sessionmaker[Session], Depends(session_factory)],
) -> Iterator[Session]:
    """One database session per request, always closed afterwards."""
    with factory() as session:
        yield session


Db = Annotated[Session, Depends(db_session)]
Factory = Annotated[sessionmaker[Session], Depends(session_factory)]
AppSettings = Annotated[Settings, Depends(settings_dep)]


def client_ip(request: Request) -> str:
    """The connecting address. Proxy headers (X-Forwarded-For) are ignored on purpose:
    anyone can send them, so trusting them would let attackers dodge rate limits."""
    return request.client.host if request.client else "unknown"


def signed_in(request: Request, db: Db, settings: AppSettings) -> SignedIn:
    """The signed-in user, or NotSignedInError."""
    current = resume_session(db, request.cookies.get(cookie_name(settings)), settings)
    db.commit()  # saves last_seen_at, or the deletion of an expired session
    if current is None:
        raise NotSignedInError
    request.state.signed_in = current  # templates read the user and CSRF token from here
    request.state.review_count = db.scalar(
        select(func.count()).select_from(Match).where(Match.status == MatchStatus.NEEDS_REVIEW)
    )  # the "To review" badge in the sidebar, on every page
    return current


User = Annotated[SignedIn, Depends(signed_in)]


def admin(current: User) -> SignedIn:
    if not current.user.is_admin:
        raise ForbiddenError
    return current


Admin = Annotated[SignedIn, Depends(admin)]


def same_origin(request: Request) -> bool:
    """True unless the browser says the request came from another site.

    Browsers send Origin on POST requests; if it is present it must be this site.
    (If it is missing, the CSRF token alone decides.)
    """
    origin = request.headers.get("origin")
    if origin is None:
        return True
    parts = urlsplit(origin)
    return (parts.scheme, parts.netloc) == (request.url.scheme, request.url.netloc)


def tokens_match(sent: object, expected: str) -> bool:
    """Constant-time comparison, so timing can't reveal how much of a token was right."""
    return isinstance(sent, str) and hmac.compare_digest(sent.encode(), expected.encode())


async def csrf_checked(request: Request, current: User) -> SignedIn:
    """For every POST: same origin, and the session's CSRF token in a header or field."""
    sent = request.headers.get(CSRF_HEADER) or (await request.form()).get(CSRF_FIELD)
    if not (same_origin(request) and tokens_match(sent, current.csrf_token)):
        raise CsrfError
    return current


Checked = Annotated[SignedIn, Depends(csrf_checked)]


async def admin_checked(request: Request, current: Admin) -> SignedIn:
    """An admin, and a valid CSRF token (for edits and reviews)."""
    return await csrf_checked(request, current)


AdminChecked = Annotated[SignedIn, Depends(admin_checked)]
