"""Read-only pages: home, data sources, and the emails sent."""

from datetime import UTC, datetime

from fastapi import APIRouter, Request
from fastapi.responses import Response
from sqlalchemy import func, select

from app.attack.lookup import techniques_for
from app.clock import LOCAL_TZ
from app.models import Alert, FeedRun, FeedSource, RunStatus
from app.web import dashboard, queries
from app.web.deps import Db, User
from app.web.templating import render

router = APIRouter()

ATTACK_CREDIT = (
    "© 2026 The MITRE Corporation. This work is reproduced and distributed with the "
    "permission of The MITRE Corporation."
)
URGENT = 5  # threats listed on the home page


@router.get("/")
def home(request: Request, db: Db, _user: User) -> Response:
    """What needs attention, each business's health, and the most urgent threats."""
    updated = db.scalar(select(func.max(FeedRun.finished_at)).where(
        FeedRun.source == FeedSource.CISA_KEV, FeedRun.status == RunStatus.SUCCESS))  # fmt: skip
    urgent, _total = dashboard.threat_rows(db)
    return render(request, "home.html", {
        "today": f"{datetime.now(UTC).astimezone(LOCAL_TZ):%A %-d %B}",
        "updated": updated,
        "attention": dashboard.attention_items(db),
        "businesses": dashboard.business_health(db),
        "urgent": urgent[:URGENT],
    })  # fmt: skip


@router.get("/feeds")
def feeds(request: Request, db: Db, _user: User) -> Response:
    families = queries.malware_this_week(db)
    return render(request, "feeds.html", {
        "feeds": dashboard.feed_health(db),
        "runs": queries.recent_runs(db),
        "families": families,
        "techniques": techniques_for(db, [name for name, _ in families]),
        "attack_credit": ATTACK_CREDIT,
    })  # fmt: skip


@router.get("/alerts")
def alerts(request: Request, db: Db, _user: User, org: int | None = None) -> Response:
    return render(request, "alerts.html", {
        "rows": queries.alert_rows(db, org),
        "organisations": dashboard.organisation_names(db),
        "selected_org": org,
    })  # fmt: skip


@router.get("/alerts/{alert_id}")
def alert_detail(request: Request, db: Db, _user: User, alert_id: int) -> Response:
    alert = db.get(Alert, alert_id)
    if alert is None:
        return render(request, "error.html", {"message": "No such email."}, status_code=404)
    # Only the plain-text version is shown: displaying stored HTML would mean trusting it.
    return render(request, "alert_detail.html", {"alert": alert})
