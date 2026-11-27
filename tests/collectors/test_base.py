"""Unit tests for collector bookkeeping helpers that don't need a database."""

from pydantic import BaseModel, ValidationError

from app.collectors.base import CollectorError, ParseResult, _dedupe, describe_error
from app.collectors.http import FetchError


class _Strict(BaseModel):
    number: int


def _validation_error() -> ValidationError:
    try:
        _Strict.model_validate({"number": "not a number"})
    except ValidationError as exc:
        return exc
    raise AssertionError("expected a ValidationError")


def test_describe_error_keeps_safe_messages() -> None:
    assert describe_error(FetchError("HTTP 503")) == "HTTP 503"
    assert describe_error(CollectorError("bad feed")) == "bad feed"


def test_describe_error_summarises_validation_errors() -> None:
    assert describe_error(_validation_error()) == "feed failed validation (1 errors)"


def test_describe_error_hides_details_of_unexpected_errors() -> None:
    message = describe_error(RuntimeError("password=hunter2 at /secret/path"))
    assert message == "unexpected error: RuntimeError"


def test_describe_error_truncates() -> None:
    assert len(describe_error(CollectorError("x" * 2000))) == 500


def test_parse_result_seen_counts_valid_and_invalid() -> None:
    assert ParseResult(rows=[{}, {}], invalid=3).seen == 5


def test_dedupe_keeps_last_row_per_external_id() -> None:
    rows = [
        {"external_id": "a", "v": 1},
        {"external_id": "b", "v": 1},
        {"external_id": "a", "v": 2},
    ]
    assert _dedupe(rows) == [{"external_id": "a", "v": 2}, {"external_id": "b", "v": 1}]
