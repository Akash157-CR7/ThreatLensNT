"""Host check, request size limit, HSTS, the 500 page, and security event logging."""

import logging

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.config import Settings
from app.matching.store import match_all
from app.models import Match
from app.web.security import HSTS
from tests.db.web import ADMIN, VIEWER, add_user, client_for, page_token, sign_in


def test_unknown_host_header_is_refused(web: TestClient) -> None:
    response = web.get("/login", headers={"Host": "evil.example"})
    assert response.status_code == 400


def test_declared_large_body_is_refused(web: TestClient) -> None:
    response = web.post("/login", content=b"x" * 1_000_001,
                        headers={"Content-Type": "application/x-www-form-urlencoded"})  # fmt: skip
    assert response.status_code == 413


def test_streamed_large_body_is_refused(web: TestClient) -> None:
    def chunks():
        for _ in range(20):
            yield b"x" * 100_000

    response = web.post("/login", content=chunks(),
                        headers={"Content-Type": "application/x-www-form-urlencoded"})  # fmt: skip
    assert response.status_code == 413


def test_hsts_only_with_secure_cookies(
    web: TestClient, matching_db: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert "Strict-Transport-Security" not in web.get("/login").headers
    monkeypatch.setenv("COOKIE_SECURE", "true")
    secure = client_for(matching_db, Settings(), "https://testserver")  # type: ignore[call-arg]
    assert secure.get("/login").headers["Strict-Transport-Security"] == HSTS


def test_unexpected_errors_show_a_reference_not_details(
    matching_db: sessionmaker[Session], settings: Settings, caplog: pytest.LogCaptureFixture
) -> None:
    client = client_for(matching_db, settings)

    def boom() -> None:
        raise RuntimeError("secret database detail")

    client.app.add_api_route("/boom", boom)  # type: ignore[attr-defined]
    # create_app() reconfigures logging (basicConfig force=True), which removes pytest's
    # root handler, so attach the capture handler to the app's logger directly.
    app_logger = logging.getLogger("app.main")
    app_logger.addHandler(caplog.handler)
    try:
        response = client.get("/boom")
    finally:
        app_logger.removeHandler(caplog.handler)
    assert response.status_code == 500
    assert "secret database detail" not in response.text and "Traceback" not in response.text
    assert "Reference:" in response.text
    assert response.headers["Content-Security-Policy"]  # error pages get the headers too
    reference = response.text.split("Reference: ")[1][:8]
    assert f"ref={reference}" in caplog.text and "secret database detail" in caplog.text


# ------------------------------------------------------------------ security events


def events(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.name == "app.security"]


def test_sign_in_events(
    web: TestClient, matching_db: sessionmaker[Session], caplog: pytest.LogCaptureFixture
) -> None:
    add_user(matching_db)
    with caplog.at_level(logging.INFO, logger="app.security"):
        sign_in(web, password="wrong-password-123")
        sign_in(web)
        web.post("/logout", data={"csrf_token": page_token(web)})
    lines = events(caplog)
    assert lines[0] == f"event=sign_in_failed email={ADMIN} ip=testclient"
    assert lines[1] == f"event=sign_in user={ADMIN} ip=testclient"
    assert lines[2] == f"event=sign_out user={ADMIN} ip=testclient"
    assert all("wrong-password" not in line for line in lines)  # never a password


def test_csrf_event_is_a_warning(admin: TestClient, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO, logger="app.security"):
        admin.post("/logout", headers={"Origin": "https://evil.example"},
                   data={"csrf_token": page_token(admin)})  # fmt: skip
    [line] = events(caplog)
    assert line.startswith(f"event=csrf_rejected user={ADMIN} path=/logout")
    assert "origin=https://evil.example" in line
    [record] = [r for r in caplog.records if r.name == "app.security"]
    assert record.levelno == logging.WARNING


def test_forbidden_event(viewer: TestClient, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO, logger="app.security"):
        viewer.get("/organisations/new")
    expected = f"event=forbidden user={VIEWER} path=/organisations/new ip=testclient"
    assert events(caplog) == [expected]


def test_admin_changes_are_logged(
    admin: TestClient, matching_db: sessionmaker[Session], settings: Settings,
    caplog: pytest.LogCaptureFixture,
) -> None:  # fmt: skip
    match_all(matching_db, settings)
    with matching_db() as db:
        match_id = db.scalar(select(Match.id).where(Match.status == "needs_review"))
    with caplog.at_level(logging.INFO, logger="app.security"):
        admin.post(f"/matches/{match_id}/review",
                   data={"csrf_token": page_token(admin), "action": "dismiss"})  # fmt: skip
        form = {"csrf_token": page_token(admin), "vendor": "Zoom", "product": "Rooms"}
        admin.post("/organisations/2/assets", data=form)
    assert events(caplog) == [
        f"event=match_reviewed match={match_id} action=dismiss by={ADMIN}",
        f"event=asset_added organisation=2 by={ADMIN}",
    ]
