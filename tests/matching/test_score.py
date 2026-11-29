"""The risk score and its bands."""

from datetime import UTC, date, datetime, timedelta

import pytest

from app.matching.score import (
    CVSS_UNKNOWN_POINTS,
    Band,
    ScoreInput,
    band,
    cvss_points,
    recency_points,
    risk_score,
)

TODAY = date(2026, 11, 29)


def days_ago(days: int) -> datetime:
    return datetime.combine(TODAY - timedelta(days=days), datetime.min.time(), tzinfo=UTC)


def item(**changes: object) -> ScoreInput:
    values: dict[str, object] = {
        "in_kev": True,
        "ransomware": False,
        "published_at": days_ago(10),
        "severity": None,
        "confidence": 1.0,
    }
    values.update(changes)
    return ScoreInput(**values)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("age", "points"),
    [(0, 20), (30, 20), (31, 15), (90, 15), (91, 8), (365, 8), (366, 3), (3000, 3)],
)
def test_recency_steps(age: int, points: int) -> None:
    assert recency_points(days_ago(age), TODAY) == points


def test_unknown_date_counts_as_old() -> None:
    assert recency_points(None, TODAY) == 3


@pytest.mark.parametrize(
    ("severity", "points"),
    [("9.8", 9.8), ("0", 0.0), ("10", 10.0), (None, CVSS_UNKNOWN_POINTS),
     ("high", CVSS_UNKNOWN_POINTS), ("11", CVSS_UNKNOWN_POINTS), ("nan", CVSS_UNKNOWN_POINTS),
     ("-1", CVSS_UNKNOWN_POINTS)],
)  # fmt: skip
def test_cvss_points(severity: str | None, points: float) -> None:
    assert cvss_points(severity) == pytest.approx(points)


def test_worked_examples() -> None:
    """The examples in docs/MATCHING.md."""
    assert risk_score(item(ransomware=True), TODAY) == 95  # 40+25+20+5+5
    assert risk_score(item(), TODAY) == 70  # fresh KEV, no ransomware
    assert risk_score(item(published_at=days_ago(1000)), TODAY) == 53
    assert risk_score(item(published_at=days_ago(1000), ransomware=True), TODAY) == 78
    assert risk_score(item(in_kev=False, confidence=0.85), TODAY) == 29  # fresh ASD alert


def test_kev_always_outranks_non_kev() -> None:
    weakest_kev = item(published_at=None, severity="0", confidence=0.0)
    strongest_other = item(in_kev=False, published_at=days_ago(0), severity="10")
    assert risk_score(weakest_kev, TODAY) > risk_score(strongest_other, TODAY)


def test_ransomware_raises_the_score() -> None:
    assert risk_score(item(ransomware=True), TODAY) - risk_score(item(), TODAY) == 25


def test_score_is_clamped() -> None:
    top = item(ransomware=True, severity="10", published_at=days_ago(0), confidence=5.0)
    assert risk_score(top, TODAY) == 100
    assert risk_score(item(in_kev=False, confidence=-3.0, severity="0"), TODAY) == 20


@pytest.mark.parametrize(
    ("score", "label"),
    [(100, Band.CRITICAL), (80, Band.CRITICAL), (79, Band.HIGH), (60, Band.HIGH),
     (59, Band.MEDIUM), (40, Band.MEDIUM), (39, Band.LOW), (0, Band.LOW)],
)  # fmt: skip
def test_bands(score: int, label: Band) -> None:
    assert band(score) is label
