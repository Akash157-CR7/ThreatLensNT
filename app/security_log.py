"""Security events: one line per event in the `app.security` log.

Each line is `event=<name> key=value ...`, easy to search ("event=sign_in_failed") or
feed to a log tool. Values are cleaned so they can't forge log lines: control
characters (such as a newline in a submitted email address) become "?", and values
are quoted. Passwords, session tokens and CSRF tokens are never passed in.
"""

import logging

from app.cli_table import printable

logger = logging.getLogger("app.security")
MAX_VALUE = 200


def _clean(value: object) -> str:
    text = printable(value, MAX_VALUE).replace('"', "'")
    return f'"{text}"' if (" " in text or text == "") else text


def security_event(event: str, *, warning: bool = False, **fields: object) -> None:
    """Log one security event; `warning=True` for things worth a closer look."""
    line = " ".join([f"event={event}", *(f"{k}={_clean(v)}" for k, v in fields.items())])
    logger.log(logging.WARNING if warning else logging.INFO, line)
