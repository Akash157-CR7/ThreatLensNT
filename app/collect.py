"""Run collectors by hand, e.g. for a demo or to check a feed.

Usage:
    python -m app.collect all
    python -m app.collect kev asd
In Docker:  docker compose run --rm worker python -m app.collect all   (or: make collect)

Exit code is 1 if any collector FAILED, so it can be used in scripts.
"""

import argparse
import sys
from collections.abc import Sequence

from app.collectors import COLLECTORS, RunSummary, run_collector
from app.collectors.http import build_client
from app.config import Settings, get_settings
from app.db import get_session_factory
from app.log_config import configure_logging
from app.models import RunStatus


def run_named(names: Sequence[str], settings: Settings) -> list[RunSummary]:
    """Run the named collectors one after another and return their summaries."""
    summaries = []
    with build_client(settings) as client:
        for name in names:
            collector = COLLECTORS[name](settings, client)
            summaries.append(run_collector(collector, get_session_factory()))
    return summaries


def format_table(summaries: Sequence[RunSummary]) -> str:
    """Render run summaries as a small fixed-width table."""
    header = f"{'source':<10} {'status':<8} {'seen':>6} {'new':>6} {'updated':>8} {'invalid':>8}"
    lines = [header, "-" * len(header)]
    for s in summaries:
        lines.append(
            f"{s.source:<10} {s.status.value:<8} {s.items_seen:>6} {s.items_new:>6} "
            f"{s.items_updated:>8} {s.items_invalid:>8}"
        )
        if s.error:
            lines.append(f"  note: {s.error}")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    """Parse arguments, run collectors, print a summary, return the exit code."""
    parser = argparse.ArgumentParser(description="Collect threat data from public feeds.")
    parser.add_argument(
        "sources", nargs="+", choices=[*COLLECTORS, "all"], help="which feeds to collect"
    )
    args = parser.parse_args(argv)

    settings = get_settings()
    configure_logging(settings.log_level)
    names = list(COLLECTORS) if "all" in args.sources else list(dict.fromkeys(args.sources))
    summaries = run_named(names, settings)
    print(format_table(summaries))
    return 1 if any(s.status is RunStatus.FAILED for s in summaries) else 0


if __name__ == "__main__":
    sys.exit(main())
