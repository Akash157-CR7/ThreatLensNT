"""Logging setup shared by the web app and the worker."""

import logging


def configure_logging(level: str) -> None:
    """Send log lines to stdout (where Docker collects them) in one consistent format."""
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
        force=True,
    )
