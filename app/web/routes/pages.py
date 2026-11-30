"""Read-only pages: overview, feed health, and alert history."""

from fastapi import APIRouter, Request
from fastapi.responses import Response

from app.attack.lookup import techniques_for
from app.matching.score import Band
from app.models import Alert
from app.web import queries
from app.web.deps import Db, User
from app.web.templating import render

router = APIRouter()

ATTACK_CREDIT = (
    "© 2026 The MITRE Corporation. This work is reproduced and distributed with the "
    "permission of The MITRE Corporation."
)


@router.get("/")
def overview(request: Request, db: Db, _user: User) -> Response:
    return render(request, "overview.html", {
        "stats": queries.overview(db),
        "feeds": queries.feed_statuses(db),
        "bands": list(Band),
    })  # fmt: skip


@router.get("/feeds")
def feeds(request: Request, db: Db, _user: User) -> Response:
    families = queries.malware_this_week(db)
    return render(request, "feeds.html", {
        "feeds": queries.feed_statuses(db),
        "runs": queries.recent_runs(db),
        "families": families,
        "techniques": techniques_for(db, [name for name, _ in families]),
        "attack_credit": ATTACK_CREDIT,
    })  # fmt: skip


@router.get("/alerts")
def alerts(request: Request, db: Db, _user: User, org: int | None = None) -> Response:
    return render(request, "alerts.html", {
        "rows": queries.alert_rows(db, org),
        "organisations": queries.organisation_choices(db),
        "selected_org": org,
    })  # fmt: skip


@router.get("/alerts/{alert_id}")
def alert_detail(request: Request, db: Db, _user: User, alert_id: int) -> Response:
    alert = db.get(Alert, alert_id)
    if alert is None:
        return render(request, "error.html", {"message": "No such alert."}, status_code=404)
    # Only the plain-text version is shown: displaying stored HTML would mean trusting it.
    return render(request, "alert_detail.html", {"alert": alert})
