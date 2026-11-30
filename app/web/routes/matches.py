"""Matches: filter, page through, and review (confirm / dismiss / reset).

A confirmed match is emailed in the next alert run; a dismissed one never is. Reset
hands the decision back to the engine. Who reviewed, and when, is recorded.
"""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated

from fastapi import APIRouter, Form, Request, status
from fastapi.responses import RedirectResponse, Response

from app.matching.engine import Thresholds
from app.matching.score import Band
from app.models import Match, MatchStatus
from app.security_log import security_event
from app.web import queries
from app.web.deps import AdminChecked, AppSettings, Db, User
from app.web.templating import render

router = APIRouter(prefix="/matches")


class Review(StrEnum):
    CONFIRM = "confirm"
    DISMISS = "dismiss"
    RESET = "reset"


def parse_enum[E: StrEnum](kind: type[E], value: str | None) -> E | None:
    """A filter value, or None if it is missing or not one of the allowed values."""
    try:
        return kind(value) if value else None
    except ValueError:
        return None


@router.get("")
def list_matches(
    request: Request, db: Db, _user: User, org: int | None = None, status: str | None = None,
    band: str | None = None, page: int = 1,
) -> Response:  # fmt: skip
    filters = queries.MatchFilters(org, parse_enum(MatchStatus, status),
                                   parse_enum(Band, band), max(page, 1))  # fmt: skip
    rows, total = queries.match_rows(db, filters)
    pages = max(1, -(-total // queries.PAGE_SIZE))  # ceiling division
    return render(request, "matches/list.html", {
        "rows": rows, "total": total, "filters": filters, "pages": pages,
        "organisations": queries.organisation_choices(db),
        "statuses": list(MatchStatus), "bands": list(Band),
    })  # fmt: skip


@router.post("/{match_id}/review")
def review_match(
    request: Request, db: Db, settings: AppSettings, admin: AdminChecked, match_id: int,
    action: Annotated[str, Form(max_length=16)] = "",
) -> Response:  # fmt: skip
    match = db.get(Match, match_id)
    choice = parse_enum(Review, action)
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
    if request.headers.get("HX-Request") == "true":
        return render(request, "matches/_row.html", {"row": queries.match_row(db, match_id)})
    return RedirectResponse("/matches", status_code=status.HTTP_303_SEE_OTHER)
