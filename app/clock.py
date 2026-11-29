"""Local time. ThreatLens NT serves the Northern Territory, so dates shown to people
(alert deadlines, digest schedules) use Darwin time, which has no daylight saving."""

from datetime import date, datetime
from zoneinfo import ZoneInfo

LOCAL_TZ = ZoneInfo("Australia/Darwin")


def local_today() -> date:
    """Today's date in Darwin."""
    return datetime.now(LOCAL_TZ).date()
