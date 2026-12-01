"""Threats (one row per threat, with tabs and live search) and the review queue."""

from typing import Annotated

from fastapi import APIRouter, Query, Request, status
from fastapi.responses import RedirectResponse, Response

from app.web import dashboard
from app.web.dashboard import Tab
from app.web.deps import Db, User
from app.web.templating import render

router = APIRouter()

TABS = [
    (Tab.ALL, "All"), (Tab.CRITICAL, "Critical"), (Tab.HIGH, "High"),
    (Tab.MEDIUM, "Medium"), (Tab.LOW, "Low"), (Tab.DISMISSED, "Dismissed"),
]  # fmt: skip


def parse_tab(value: str | None) -> Tab:
    try:
        return Tab(value) if value else Tab.ALL
    except ValueError:
        return Tab.ALL


@router.get("/threats")
def list_threats(
    request: Request, db: Db, _user: User, tab: str | None = None, org: str | None = None,
    q: str = "", page: int = 1,
) -> Response:  # fmt: skip
    """The full page, or (for HTMX search and filters) the same page; HTMX keeps the list."""
    chosen = parse_tab(tab)
    org_id = int(org) if org and org.isdigit() else None
    search = q.strip()[:100]
    rows, total = dashboard.threat_rows(db, chosen, org_id, search, max(page, 1))
    return render(request, "threats/list.html", {
        "rows": rows, "total": total, "tab": chosen.value,
        "tabs": [(t.value, label) for t, label in TABS],
        "org": org_id, "q": search, "page": max(page, 1),
        "pages": max(1, -(-total // dashboard.PAGE_SIZE)),
        "organisations": dashboard.organisation_names(db),
    })  # fmt: skip


@router.get("/threats/{threat_id}")
def threat_detail(request: Request, db: Db, _user: User, threat_id: int) -> Response:
    """The plain-English answers for one threat, loaded when its row is opened."""
    detail = dashboard.threat_detail(db, threat_id)
    if detail is None:
        return render(request, "error.html", {"message": "No such threat."}, status_code=404)
    return render(request, "threats/_detail.html", {"detail": detail})


@router.get("/review")
def review_queue(request: Request, db: Db, _user: User) -> Response:
    return render(request, "review.html", {"items": dashboard.review_items(db)})


@router.get("/matches")
def old_matches_page(
    status_filter: Annotated[str | None, Query(alias="status")] = None, band: str | None = None
) -> Response:
    """The old Matches page: send bookmarks to where that view lives now."""
    if status_filter == "needs_review":
        target = "/review"
    else:
        target = f"/threats?tab={parse_tab(band).value}" if band else "/threats"
    return RedirectResponse(target, status_code=status.HTTP_308_PERMANENT_REDIRECT)
