"""Jinja2 setup for the dashboard.

Autoescaping is on for every template (not just *.html), so any text from feeds,
inventory files or users is shown as text, never run as markup. StrictUndefined
turns a template typo into an error instead of a silently empty value.
"""

from datetime import datetime
from pathlib import Path
from typing import Any

from fastapi import Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from jinja2 import Environment, FileSystemLoader, StrictUndefined

from app.alerting.plain import product_label
from app.clock import LOCAL_TZ
from app.matching.score import band
from app.web.dashboard import FEED_NAMES, KIND_LABELS, METHOD_LABELS, STATUS_LABELS, relative_time
from app.web.deps import CSRF_FIELD, CSRF_HEADER

TEMPLATE_DIR = Path(__file__).parent / "templates"


def review_actions(status: str) -> list[tuple[str, str]]:
    """The review buttons that make sense for a match's current status."""
    return {
        "matched": [("dismiss", "Dismiss")],
        "needs_review": [("confirm", "Confirm"), ("dismiss", "Dismiss")],
        "confirmed": [("dismiss", "Dismiss"), ("reset", "Undo")],
        "dismissed": [("reset", "Restore")],
    }.get(status, [])


def local_time(value: datetime | None) -> str:
    """e.g. "30 Nov 2026, 14:05" in Darwin time; "" for None."""
    if value is None:
        return ""
    return value.astimezone(LOCAL_TZ).strftime("%-d %b %Y, %H:%M")


_env = Environment(
    loader=FileSystemLoader(TEMPLATE_DIR),
    autoescape=True,
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
)
_env.filters.update(
    local_time=local_time,
    band=band,
    relative=relative_time,
    status_label=lambda value: STATUS_LABELS.get(str(value), str(value).replace("_", " ")),
    method_label=lambda value: METHOD_LABELS.get(str(value), str(value)),
    kind_label=lambda value: KIND_LABELS.get(str(value), str(value)),
    feed_name=lambda value: FEED_NAMES.get(str(value), str(value)),
    product=lambda thing: product_label(thing.vendor or "", thing.product or ""),
    sentence=lambda text: str(text)[:1].upper() + str(text)[1:],  # not |capitalize: it lowercases
)
_env.globals.update(csrf_field=CSRF_FIELD, csrf_header=CSRF_HEADER, actions_for=review_actions)
templates = Jinja2Templates(env=_env)


def render(
    request: Request, name: str, context: dict[str, Any] | None = None, status_code: int = 200
) -> HTMLResponse:
    """Render a page. `signed` (user + CSRF token) is always available to templates."""
    values = {
        "signed": getattr(request.state, "signed_in", None),
        "review_count": getattr(request.state, "review_count", 0),  # sidebar badge
        **(context or {}),
    }
    return templates.TemplateResponse(request, name, values, status_code=status_code)
