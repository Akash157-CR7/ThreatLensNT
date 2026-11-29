"""Match collected threats to the products each business runs.

Usage:
    python -m app.match --org 1 --dry-run   show what would match, save nothing
    python -m app.match --org 1             match and save one organisation
    python -m app.match --all               match and save every organisation
Options: --limit N (rows to show, 0 = all), --status needs_review (filter the rows)
In Docker:  make match ORG=1 DRY=1   (or: make match, for all)

Exit codes: 0 success, 1 unknown organisation, 2 bad arguments.
"""

import argparse
import sys
from collections import Counter
from collections.abc import Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.cli_table import format_table, printable
from app.config import Settings, get_settings
from app.db import get_session_factory
from app.log_config import configure_logging
from app.matching.score import Band
from app.matching.store import (
    MatchSummary,
    ScoredMatch,
    build_matcher,
    compute_matches,
    lock_organisation,
    match_all,
    save_matches,
)
from app.models import MatchStatus, Organisation

VERSION_NOTE = (
    "Versions are not checked: KEV does not list affected versions, so every match "
    "means 'you run this product - make sure it is fully patched'."
)


def describe(scored: Sequence[ScoredMatch]) -> str:
    """One line: how many matches, by band, and how many need review."""
    bands = Counter(m.band for m in scored)
    review = sum(m.status is MatchStatus.NEEDS_REVIEW for m in scored)
    by_band = ", ".join(f"{bands[b]} {b}" for b in Band)
    return f"{len(scored)} matches: {by_band}; {review} need review."


def match_table(scored: Sequence[ScoredMatch], limit: int) -> str:
    shown = scored if limit == 0 else scored[:limit]
    rows = [
        (
            m.score, m.band, m.status, printable(m.threat.external_id, 20),
            printable(m.threat.title, 50),
            m.threat.published_at.date() if m.threat.published_at else "",
            printable(f"{m.asset.vendor} {m.asset.product}", 40),
            f"{m.method} {m.confidence:.0%}",
        )
        for m in shown
    ]  # fmt: skip
    headers = ["score", "band", "status", "threat", "title", "added", "asset", "how"]
    table = format_table(headers, rows)
    if len(shown) < len(scored):
        table += f"\n... and {len(scored) - len(shown)} more (use --limit 0 to show all)"
    return table


def summary_line(summary: MatchSummary) -> str:
    return (
        f"Saved: {summary.new} new, {summary.updated} updated, {summary.unchanged} unchanged, "
        f"{summary.removed} removed."
    )


def run_one(
    session: Session, settings: Settings, org_id: int, *, dry_run: bool, limit: int,
    status: MatchStatus | None,
) -> str | None:  # fmt: skip
    """Match one organisation and describe the result; None if it doesn't exist."""
    org = session.get(Organisation, org_id)
    if org is None:
        return None
    title = f"{printable(org.name)} ({printable(org.town)})"
    if org.is_demo:
        title += "  [fictional demo business]"

    matcher = build_matcher(session, settings)
    if not matcher.threats:
        return f"{title}\n\nNo threats collected yet. Run: make collect"
    if not dry_run:
        lock_organisation(session, org_id)
    scored = compute_matches(session, org_id, matcher)
    lines = [title, ""]
    if dry_run:
        lines.append("Dry run: nothing was saved.")
    else:
        summary = save_matches(session, org_id, scored)
        session.commit()
        lines.append(summary_line(summary))
    lines.append(describe(scored))
    shown = [m for m in scored if status is None or m.status is status]
    if shown:
        lines += ["", match_table(shown, limit)]
    lines += ["", VERSION_NOTE]
    return "\n".join(lines)


def run_all(settings: Settings) -> str:
    factory = get_session_factory()
    summaries = match_all(factory, settings)
    if not summaries:
        return "No organisations yet. Load the demo ones with: python -m app.seed"
    with factory() as session:
        names = dict(session.execute(select(Organisation.id, Organisation.name)).all())
    rows = [
        (s.organisation_id, names.get(s.organisation_id, "?"), s.total, s.needs_review, s.new,
         s.updated, s.removed)
        for s in summaries
    ]  # fmt: skip
    headers = ["id", "organisation", "matches", "review", "new", "updated", "removed"]
    return format_table(headers, rows)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Match threats to each business's assets.")
    which = parser.add_mutually_exclusive_group(required=True)
    which.add_argument("--org", type=int, metavar="ID", help="one organisation")
    which.add_argument("--all", action="store_true", help="every organisation (saves)")
    parser.add_argument("--dry-run", action="store_true", help="show matches, save nothing")
    parser.add_argument("--limit", type=int, default=20, metavar="N", help="rows (0 = all)")
    parser.add_argument(
        "--status", choices=[s.value for s in MatchStatus], help="only rows with this status"
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.limit < 0:
        parser.error("--limit must be 0 or more")
    if args.all and args.dry_run:
        parser.error("--dry-run needs --org")

    settings = get_settings()
    configure_logging(settings.log_level)
    if args.all:
        print(run_all(settings))
        return 0
    status = MatchStatus(args.status) if args.status else None
    with get_session_factory()() as session:
        output = run_one(
            session, settings, args.org, dry_run=args.dry_run, limit=args.limit, status=status
        )
    if output is None:
        print(f"No organisation with id {args.org}.", file=sys.stderr)
        return 1
    print(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
