"""Sign in and sign out.

The sign-in form has no session yet, so its CSRF protection is a "double-submit"
token: a random value set as a cookie and also put in the form. Another site can make
a browser send the cookie, but can't read it to copy it into the form.
"""

import secrets
import unicodedata
from typing import Annotated
from urllib.parse import urlsplit, urlunsplit

from fastapi import APIRouter, Form, Request, status
from fastapi.responses import RedirectResponse, Response

from app.auth.ratelimit import is_locked_out, record_attempt
from app.auth.sessions import cookie_name, delete_expired_sessions, end_session, start_session
from app.auth.users import authenticate
from app.security_log import security_event
from app.web.deps import AppSettings, Checked, Db, client_ip, same_origin, tokens_match
from app.web.templating import render

router = APIRouter()

LOGIN_CSRF_COOKIE = "threatlens_login_csrf"
GENERIC_ERROR = "Email or password is incorrect."


def safe_next(value: str | None) -> str:
    """Only a path on this site, so ?next= can't send people to another website.

    Refused, falling back to "/":
    - anything with a scheme or host ("https://evil.example", "//evil.example");
    - backslashes, which some browsers treat as "/" ("/\\evil.example");
    - whitespace and control characters, which browsers strip from URLs, so
      "/<tab>/evil.example" would become "//evil.example".
    The result is rebuilt from the parsed path and query only.
    """
    if not value or not value.startswith("/") or value.startswith("//") or "\\" in value:
        return "/"
    if any(ch.isspace() or unicodedata.category(ch).startswith("C") for ch in value):
        return "/"
    parts = urlsplit(value)
    if parts.scheme or parts.netloc:
        return "/"
    return urlunsplit(("", "", parts.path, parts.query, ""))


def login_page(
    request: Request, settings: AppSettings, *, error: str | None = None,
    next_path: str = "/", status_code: int = 200,
) -> Response:  # fmt: skip
    """The sign-in form, with a fresh double-submit CSRF token."""
    token = secrets.token_urlsafe(32)
    response = render(
        request, "login.html",
        {"login_csrf": token, "error": error, "next": safe_next(next_path)},
        status_code=status_code,
    )  # fmt: skip
    response.set_cookie(
        LOGIN_CSRF_COOKIE, token, max_age=3600, path="/login", httponly=True,
        samesite="strict", secure=settings.secure_cookies(),
    )  # fmt: skip
    return response


@router.get("/login")
def show_login(request: Request, settings: AppSettings, next: str = "/") -> Response:
    return login_page(request, settings, next_path=next)


@router.post("/login")
def sign_in(
    request: Request,
    db: Db,
    settings: AppSettings,
    email: Annotated[str, Form(max_length=320)],
    password: Annotated[str, Form(max_length=1024)],
    csrf_token: Annotated[str, Form(max_length=100)],
    next: Annotated[str, Form(max_length=500)] = "/",
) -> Response:
    """Check the form token and rate limit, then the password."""
    if not (same_origin(request)
            and tokens_match(csrf_token, request.cookies.get(LOGIN_CSRF_COOKIE, ""))):  # fmt: skip
        security_event("sign_in_form_rejected", warning=True, ip=client_ip(request))
        return login_page(request, settings, next_path=next, status_code=403,
                          error="This form had expired. Please try again.")  # fmt: skip

    address, ip = email.strip().lower(), client_ip(request)
    if is_locked_out(db, address, ip, settings):
        security_event("sign_in_locked_out", warning=True, email=address, ip=ip)
        wait = f"Too many attempts. Please wait {settings.login_window_minutes} minutes."
        return login_page(request, settings, next_path=next, status_code=429, error=wait)

    user = authenticate(db, address, password)
    record_attempt(db, address, ip, succeeded=user is not None)
    if user is None:
        db.commit()
        security_event("sign_in_failed", email=address, ip=ip)
        return login_page(request, settings, next_path=next, error=GENERIC_ERROR,
                          status_code=status.HTTP_401_UNAUTHORIZED)  # fmt: skip

    delete_expired_sessions(db, settings)
    token = start_session(db, user)  # a new token every sign-in: no session fixation
    db.commit()
    security_event("sign_in", user=user.email, ip=ip)
    response = RedirectResponse(safe_next(next), status_code=status.HTTP_303_SEE_OTHER)
    response.set_cookie(
        cookie_name(settings), token, httponly=True, samesite="lax", path="/",
        secure=settings.secure_cookies(),
    )  # fmt: skip
    response.delete_cookie(LOGIN_CSRF_COOKIE, path="/login")
    return response


@router.post("/logout")
def sign_out(request: Request, db: Db, settings: AppSettings, current: Checked) -> Response:
    end_session(db, request.cookies.get(cookie_name(settings)))
    db.commit()
    security_event("sign_out", user=current.user.email, ip=client_ip(request))
    response = RedirectResponse("/login", status_code=status.HTTP_303_SEE_OTHER)
    response.delete_cookie(cookie_name(settings), path="/")
    return response
