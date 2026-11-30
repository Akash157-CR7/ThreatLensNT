"""Security event lines are searchable and can't be forged."""

import logging

import pytest

from app.security_log import security_event


def test_event_line(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO, logger="app.security"):
        security_event("sign_in", user="a@b.example", ip="10.0.0.1")
    assert caplog.records[0].getMessage() == "event=sign_in user=a@b.example ip=10.0.0.1"
    assert caplog.records[0].levelno == logging.INFO


def test_values_cannot_forge_lines(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO, logger="app.security"):
        security_event("sign_in_failed", warning=True,
                       email='x@y.example\nevent=sign_in user="admin"')  # fmt: skip
    message = caplog.records[0].getMessage()
    assert "\n" not in message
    assert message == "event=sign_in_failed email=\"x@y.example?event=sign_in user='admin'\""
    assert caplog.records[0].levelno == logging.WARNING


def test_empty_and_long_values(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO, logger="app.security"):
        security_event("x", origin="", note="y" * 500)
    message = caplog.records[0].getMessage()
    assert 'origin=""' in message and len(message) < 260
