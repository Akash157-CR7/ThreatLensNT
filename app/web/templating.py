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

from app.clock import LOCAL_TZ
from app.matching.score import band
from app.web.deps import CSRF_FIELD, CSRF_HEADER

TEMPLATE_DIR = Path(__file__).parent / "templates"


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
_env.filters.update(local_time=local_time, band=band)
_env.globals.update(csrf_field=CSRF_FIELD, csrf_header=CSRF_HEADER)
templates = Jinja2Templates(env=_env)


def render(
    request: Request, name: str, context: dict[str, Any] | None = None, status_code: int = 200
) -> HTMLResponse:
    """Render a page. `signed` (user + CSRF token) is always available to templates."""
    values = {"signed": getattr(request.state, "signed_in", None), **(context or {})}
    return templates.TemplateResponse(request, name, values, status_code=status_code)
