"""Risk score: how urgently a business should act on a match, from 0 to 100.

A weighted sum. The weights fall in the order the project brief sets:
KEV > ransomware > recency > CVSS > confidence.

| factor                 | points                                         |
|------------------------|------------------------------------------------|
| in CISA KEV            | 40                                             |
| known ransomware use   | 25                                             |
| recency (date added)   | 20 (<=30 days), 15 (<=90), 8 (<=365), 3 (older) |
| CVSS base score        | 0-10 (score / 10 x 10); unknown counts as 5    |
| match confidence       | 0-5                                            |

KEV alone (40) outweighs every other factor added together for a non-KEV item
(20 + 10 + 5 = 35), so a known-exploited vulnerability always ranks above one that
isn't. See docs/MATCHING.md for worked examples.
"""

from dataclasses import dataclass
from datetime import date, datetime
from enum import StrEnum

KEV_POINTS = 40
RANSOMWARE_POINTS = 25
RECENCY_STEPS = ((30, 20), (90, 15), (365, 8))  # (max age in days, points)
OLDER_POINTS = 3  # also used when the date is unknown
CVSS_MAX_POINTS = 10
CVSS_UNKNOWN_POINTS = 5  # neutral: KEV has no CVSS, and NVD enrichment is optional
CONFIDENCE_MAX_POINTS = 5


class Band(StrEnum):
    """A label for the score, for people who don't want a number."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


BAND_FLOORS = ((80, Band.CRITICAL), (60, Band.HIGH), (40, Band.MEDIUM))


@dataclass(frozen=True)
class ScoreInput:
    """The facts about one match that the score depends on."""

    in_kev: bool
    ransomware: bool
    published_at: datetime | None
    severity: str | None  # CVSS base score as text, e.g. "9.8"; None if unknown
    confidence: float  # 0-1, from the matcher


def recency_points(published_at: datetime | None, today: date) -> int:
    """More points the more recently the threat was published (KEV: date added)."""
    if published_at is None:
        return OLDER_POINTS
    age_days = (today - published_at.date()).days
    for max_age, points in RECENCY_STEPS:
        if age_days <= max_age:
            return points
    return OLDER_POINTS


def cvss_points(severity: str | None) -> float:
    """Scale a CVSS base score (0-10) to 0-10 points; anything else counts as unknown."""
    try:
        cvss = float(severity) if severity is not None else None
    except ValueError:
        cvss = None
    if cvss is None or not 0 <= cvss <= 10:  # also rejects NaN
        return CVSS_UNKNOWN_POINTS
    return cvss / 10 * CVSS_MAX_POINTS


def risk_score(item: ScoreInput, today: date) -> int:
    """The 0-100 risk score for one match."""
    total = (
        (KEV_POINTS if item.in_kev else 0)
        + (RANSOMWARE_POINTS if item.ransomware else 0)
        + recency_points(item.published_at, today)
        + cvss_points(item.severity)
        + max(0.0, min(1.0, item.confidence)) * CONFIDENCE_MAX_POINTS
    )
    return max(0, min(100, round(total)))


def band(score: int) -> Band:
    """critical >= 80, high >= 60, medium >= 40, otherwise low."""
    for floor, label in BAND_FLOORS:
        if score >= floor:
            return label
    return Band.LOW
