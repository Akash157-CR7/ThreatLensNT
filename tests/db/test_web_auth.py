"""Dashboard sign-in, sessions, CSRF, rate limiting and security headers."""

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update
from sqlalchemy.orm import Session, sessionmaker

from app.auth.sessions import COOKIE_NAME, cookie_name, hash_token
from app.auth.users import disable_user, find_user
from app.config import Settings
from app.models import LoginAttempt, UserSession
from app.web.security import CSP
from tests.db.web import ADMIN, PASSWORD, add_user, client_for, form_token, page_token, sign_in

PAGES = ["/", "/organisations", "/organisations/1", "/organisations/new", "/threats",
         "/threats/1", "/review", "/alerts", "/alerts/1", "/feeds",
         "/organisations/1/edit"]  # fmt: skip


# ------------------------------------------------------------------ signed out


@pytest.mark.parametrize("path", PAGES)
def test_every_page_needs_sign_in(web: TestClient, path: str) -> None:
    response = web.get(path)
    assert response.status_code == 303
    assert response.headers["location"].startswith("/login?next=")


def test_htmx_requests_are_told_to_go_to_sign_in(web: TestClient) -> None:
    response = web.get("/threats", headers={"HX-Request": "true"})
    assert response.status_code == 401
    assert response.headers["HX-Redirect"] == "/login"


@pytest.mark.parametrize(
    "path", ["/organisations", "/organisations/1/assets", "/matches/1/review", "/logout"]
)
def test_posts_need_sign_in(web: TestClient, path: str) -> None:
    assert web.post(path, data={"csrf_token": "x"}).status_code == 303


# ------------------------------------------------------------------ signing in


def test_sign_in_sets_a_hardened_cookie_and_stores_only_a_hash(
    web: TestClient, matching_db: sessionmaker[Session]
) -> None:
    add_user(matching_db)
    response = sign_in(web, next="/matches")
    assert response.status_code == 303
    assert response.headers["location"] == "/matches"
    cookie = response.headers["set-cookie"]
    assert cookie.startswith(f"{COOKIE_NAME}=")
    assert "HttpOnly" in cookie and "SameSite=lax" in cookie and "Path=/" in cookie
    assert "Secure" not in cookie  # plain http in development
    token = web.cookies[COOKIE_NAME]
    with matching_db() as db:
        stored = db.scalars(select(UserSession.token_hash)).all()
    assert stored == [hash_token(token)] and token not in stored
    assert web.get("/").status_code == 200


WRONG = [(ADMIN, "wrong-password-123"), ("nobody@threatlens.example", PASSWORD)]


@pytest.mark.parametrize(("email", "password"), WRONG)
def test_wrong_email_or_password_gets_the_same_answer(
    web: TestClient, matching_db: sessionmaker[Session], email: str, password: str
) -> None:
    add_user(matching_db)
    response = sign_in(web, email, password)
    assert response.status_code == 401
    assert "Email or password is incorrect." in response.text
    assert COOKIE_NAME not in web.cookies


def test_email_is_case_insensitive(web: TestClient, matching_db: sessionmaker[Session]) -> None:
    add_user(matching_db)
    assert sign_in(web, "  Admin@ThreatLens.Example ").status_code == 303


def test_sign_in_form_needs_its_token(web: TestClient, matching_db: sessionmaker[Session]) -> None:
    add_user(matching_db)
    response = web.post("/login", data={"email": ADMIN, "password": PASSWORD,
                                        "csrf_token": "guessed"})  # fmt: skip
    assert response.status_code == 403
    assert "expired" in response.text


def test_sign_in_from_another_site_is_refused(
    web: TestClient, matching_db: sessionmaker[Session]
) -> None:
    add_user(matching_db)
    token = form_token(web.get("/login").text)
    form = {"email": ADMIN, "password": PASSWORD, "csrf_token": token}
    response = web.post("/login", headers={"Origin": "https://evil.example"}, data=form)
    assert response.status_code == 403


@pytest.mark.parametrize("target", ["//evil.example/x", "https://evil.example", "/\\evil"])
def test_next_cannot_leave_the_site(
    web: TestClient, matching_db: sessionmaker[Session], target: str
) -> None:
    add_user(matching_db)
    assert sign_in(web, next=target).headers["location"] == "/"


def test_a_planted_session_cookie_is_replaced(
    web: TestClient, matching_db: sessionmaker[Session]
) -> None:
    """Session fixation: a token set before sign-in must not become a valid session."""
    add_user(matching_db)
    web.cookies.set(COOKIE_NAME, "planted-by-attacker", domain="testserver.local", path="/")
    sign_in(web)
    assert web.cookies[COOKIE_NAME] != "planted-by-attacker"
    with matching_db() as db:
        assert db.scalar(select(UserSession).where(
            UserSession.token_hash == hash_token("planted-by-attacker"))) is None  # fmt: skip


def test_secure_cookie_when_configured(
    matching_db: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("COOKIE_SECURE", "true")
    settings = Settings()  # type: ignore[call-arg]
    add_user(matching_db)
    client = client_for(matching_db, settings, "https://testserver")  # Secure needs https
    login = client.get("/login")
    assert "Secure" in login.headers["set-cookie"]
    response = sign_in(client)
    assert response.headers["set-cookie"].startswith(f"__Host-{COOKIE_NAME}=")
    assert "Secure" in response.headers["set-cookie"]
    assert cookie_name(settings) == f"__Host-{COOKIE_NAME}"


# ------------------------------------------------------------------ rate limiting


def test_too_many_failures_locks_the_email(
    web: TestClient, matching_db: sessionmaker[Session]
) -> None:
    add_user(matching_db)
    for _ in range(5):
        assert sign_in(web, password="wrong-password-123").status_code == 401
    response = sign_in(web)  # even the right password is refused now
    assert response.status_code == 429
    assert "Too many attempts" in response.text


def test_failures_before_a_success_do_not_count(
    web: TestClient, matching_db: sessionmaker[Session]
) -> None:
    add_user(matching_db)
    for _ in range(4):
        sign_in(web, password="wrong-password-123")
    assert sign_in(web).status_code == 303
    for _ in range(4):
        sign_in(web, password="wrong-password-123")
    assert sign_in(web).status_code == 303


def test_too_many_failures_from_one_address(
    matching_db: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LOGIN_MAX_FAILURES_PER_IP", "3")
    client = client_for(matching_db, Settings())  # type: ignore[call-arg]
    add_user(matching_db)
    for n in range(3):
        sign_in(client, f"guess{n}@threatlens.example", "wrong-password-123")
    assert sign_in(client).status_code == 429


def test_old_attempts_expire(web: TestClient, matching_db: sessionmaker[Session]) -> None:
    add_user(matching_db)
    for _ in range(5):
        sign_in(web, password="wrong-password-123")
    with matching_db() as db:
        db.execute(update(LoginAttempt).values(
            created_at=datetime.now(UTC) - timedelta(minutes=16)))  # fmt: skip
        db.commit()
    assert sign_in(web).status_code == 303


# ------------------------------------------------------------------ sessions


def age_sessions(factory: sessionmaker[Session], **values: datetime) -> None:
    with factory() as db:
        db.execute(update(UserSession).values(**values))
        db.commit()


def test_idle_session_expires(admin: TestClient, matching_db: sessionmaker[Session]) -> None:
    age_sessions(matching_db, last_seen_at=datetime.now(UTC) - timedelta(minutes=31))
    assert admin.get("/").status_code == 303
    with matching_db() as db:
        assert db.scalars(select(UserSession)).all() == []  # deleted, not just refused


def test_session_has_a_maximum_age(admin: TestClient, matching_db: sessionmaker[Session]) -> None:
    age_sessions(matching_db, created_at=datetime.now(UTC) - timedelta(hours=9))
    assert admin.get("/").status_code == 303


def test_sign_out_ends_the_session_everywhere(
    admin: TestClient, matching_db: sessionmaker[Session]
) -> None:
    token = admin.cookies[COOKIE_NAME]
    response = admin.post("/logout", data={"csrf_token": page_token(admin)})
    assert response.status_code == 303 and response.headers["location"] == "/login"
    admin.cookies.set(COOKIE_NAME, token, domain="testserver.local", path="/")  # replay it
    assert admin.get("/").status_code == 303


def test_disabled_user_is_signed_out(admin: TestClient, matching_db: sessionmaker[Session]) -> None:
    with matching_db() as db:
        user = find_user(db, ADMIN)
        assert user is not None
        disable_user(db, user)
        db.commit()
    assert admin.get("/").status_code == 303
    assert sign_in(admin).status_code == 401


# ------------------------------------------------------------------ CSRF


def test_post_without_csrf_token_is_refused(admin: TestClient) -> None:
    response = admin.post("/logout")
    assert response.status_code == 403
    assert "reload the page" in response.text


def test_post_with_another_sessions_token_is_refused(
    admin: TestClient, matching_db: sessionmaker[Session], settings: Settings
) -> None:
    mine = page_token(admin)
    other = client_for(matching_db, settings)
    assert sign_in(other).status_code == 303
    assert other.post("/logout", data={"csrf_token": mine}).status_code == 403


def test_post_from_another_origin_is_refused(admin: TestClient) -> None:
    token = page_token(admin)
    response = admin.post("/logout", data={"csrf_token": token},
                          headers={"Origin": "https://evil.example"})  # fmt: skip
    assert response.status_code == 403


def test_csrf_token_in_htmx_header_works(admin: TestClient) -> None:
    token = page_token(admin)
    headers = {"X-CSRF-Token": token, "Origin": "http://testserver"}
    response = admin.post("/logout", headers=headers)
    assert response.status_code == 303


# ------------------------------------------------------------------ headers


def test_pages_send_security_headers(admin: TestClient) -> None:
    response = admin.get("/")
    assert response.headers["Content-Security-Policy"] == CSP
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Referrer-Policy"] == "same-origin"
    assert response.headers["Cache-Control"] == "no-store"


def test_static_files_are_served_with_headers(web: TestClient) -> None:
    for path in ("/static/app.css", "/static/vendor/htmx-2.0.11.min.js"):
        response = web.get(path)
        assert response.status_code == 200
        assert response.headers["X-Content-Type-Options"] == "nosniff"
