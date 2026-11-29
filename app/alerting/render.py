"""Render alert content into an email's plain-text and HTML bodies with Jinja2.

Security: HTML templates are auto-escaped, so text from feeds or inventory files
(e.g. a product named "<script>") can never become markup. The plain-text template is
not escaped, because escaping would show "&amp;" to the reader. StrictUndefined
turns a typo in a template into an error instead of a silently blank section.
"""

from dataclasses import dataclass
from functools import lru_cache

from jinja2 import Environment, PackageLoader, StrictUndefined, select_autoescape

from app.alerting.content import AlertContent
from app.alerting.plain import VERSION_NOTE
from app.matching.score import Band

BAND_COLOURS = {
    Band.CRITICAL: "#b91c1c",
    Band.HIGH: "#c2410c",
    Band.MEDIUM: "#a16207",
    Band.LOW: "#3f6212",
}


@dataclass(frozen=True)
class RenderedEmail:
    subject: str
    text: str
    html: str


@lru_cache
def environment() -> Environment:
    """The Jinja2 environment (templates are loaded once and cached)."""
    env = Environment(
        loader=PackageLoader("app.alerting", "templates"),
        autoescape=select_autoescape(enabled_extensions=("html.j2",), default=False),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )
    env.globals.update(version_note=VERSION_NOTE, band_colours=BAND_COLOURS)
    return env


def render(content: AlertContent) -> RenderedEmail:
    """Both bodies for one email."""
    env = environment()
    return RenderedEmail(
        subject=content.subject,
        text=env.get_template("email.txt.j2").render(c=content),
        html=env.get_template("email.html.j2").render(c=content),
    )
