"""Reviewing a match: confirm, dismiss, or reset (admins only).

A confirmed match is emailed in the next alert run; a dismissed one never is. Reset
hands the decision back to the engine. Who reviewed, and when, is recorded.

The same action is used from two places, and `view` says which piece of page to send
back: "review" (a card on the To review page) or "threat" (a row in a threat's detail).
"""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated

from fastapi import APIRouter, Form, Request, status
from fastapi.responses import RedirectResponse, Response

from app.matching.engine import Thresholds
from app.models import Asset, Match, MatchStatus, Organisation, Threat
from app.security_log import security_event
from app.web.dashboard import ReviewItem
from app.web.deps import AdminChecked, AppSettings, Db
from app.web.templating import render

router = APIRouter(prefix="/matches")

TOASTS = {
    "confirm": "Confirmed: it will be in the business's next email.",
    "dismiss": "Dismissed: the business won't be told about it.",
    "reset": "Reset: back to the matching engine's decision.",
}


class Review(StrEnum):
    CONFIRM = "confirm"
    DISMISS = "dismiss"
    RESET = "reset"


def parse_review(value: str | None) -> Review | None:
    try:
        return Review(value) if value else None
    except ValueError:
        return None


@router.post("/{match_id}/review")
def review_match(
    request: Request, db: Db, settings: AppSettings, admin: AdminChecked, match_id: int,
    action: Annotated[str, Form(max_length=16)] = "",
    view: Annotated[str, Form(max_length=16)] = "threat",
) -> Response:  # fmt: skip
    match = db.get(Match, match_id)
    choice = parse_review(action)
    if match is None or choice is None:
        return render(request, "error.html", {"message": "No such match or action."}, 404)
    if choice is Review.RESET:
        thresholds = Thresholds(settings.match_min_confidence, settings.match_auto_confidence)
        computed = thresholds.status(match.confidence) or MatchStatus.NEEDS_REVIEW
        match.status, match.reviewed_at, match.reviewed_by_id = computed.value, None, None
    else:
        decided = MatchStatus.CONFIRMED if choice is Review.CONFIRM else MatchStatus.DISMISSED
        match.status = decided.value
        match.reviewed_at, match.reviewed_by_id = datetime.now(UTC), admin.user.id
    db.commit()
    security_event("match_reviewed", match=match_id, action=choice.value, by=admin.user.email)

    if request.headers.get("HX-Request") != "true":
        target = "/review" if view == "review" else "/threats"
        return RedirectResponse(target, status_code=status.HTTP_303_SEE_OTHER)
    toast = TOASTS[choice.value]
    org, asset = db.get(Organisation, match.organisation_id), db.get(Asset, match.asset_id)
    if view == "review":
        if match.status == MatchStatus.NEEDS_REVIEW:  # undone: show the question again
            item = ReviewItem(match, org, asset, db.get(Threat, match.threat_id))  # type: ignore[arg-type]
            return render(request, "review/_card.html", {"item": item, "toast_message": toast})
        return render(request, "review/_decided.html", {"match": match, "toast_message": toast})
    return render(request, "threats/_match.html",
                  {"m": match, "org": org, "asset": asset, "toast_message": toast})  # fmt: skip
