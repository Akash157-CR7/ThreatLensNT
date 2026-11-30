"""Helpers for dashboard tests: a test client on the test database, users, sign-in."""

import re

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from app.auth.users import create_user
from app.config import Settings
from app.main import create_app
from app.models import Role
from app.web.deps import session_factory

PASSWORD = "tropical-thunderstorm-41"  # gitleaks:allow - test-only password
ADMIN = "admin@threatlens.example"
VIEWER = "viewer@threatlens.example"

_CSRF = re.compile(r'name="csrf_token" value="([^"]+)"')


def client_for(
    factory: sessionmaker[Session], settings: Settings, base_url: str = "http://testserver"
) -> TestClient:
    app = create_app(settings)
    app.dependency_overrides[session_factory] = lambda: factory
    return TestClient(app, base_url=base_url, follow_redirects=False)


def add_user(factory: sessionmaker[Session], email: str = ADMIN, role: Role = Role.ADMIN) -> int:
    with factory() as db:
        user = create_user(db, email, PASSWORD, role)
        db.commit()
        return user.id


def form_token(html: str) -> str:
    found = _CSRF.search(html)
    assert found, "no CSRF field on the page"
    return found.group(1)


def sign_in(client: TestClient, email: str = ADMIN, password: str = PASSWORD, **extra: str):
    """Load the form (gets the double-submit cookie) and submit it."""
    token = form_token(client.get("/login").text)
    return client.post("/login", data={"email": email, "password": password,
                                       "csrf_token": token, **extra})  # fmt: skip


def page_token(client: TestClient, path: str = "/organisations") -> str:
    """The signed-in session's CSRF token, read from a page's forms."""
    response = client.get(path)
    assert response.status_code == 200, response.text
    return form_token(response.text)
