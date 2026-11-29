"""Preview, send and look back at plain-English email alerts.

Usage:
    python -m app.alerts preview --org 1 [--kind digest] [--html]   show, send nothing
    python -m app.alerts send [--org 1]      first summary / immediate alerts, retries
    python -m app.alerts digest [--org 1]    the weekly digest, now
    python -m app.alerts history --org 1 [--show ID]
In Docker:  make alerts-preview ORG=1 / make alerts / make digest
Sent email goes to Mailpit locally: http://127.0.0.1:8025

Exit codes: 0 success, 1 not found or a delivery failed, 2 bad arguments.
"""

import argparse
import sys
from collections.abc import Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.alerting.mailer import SmtpMailer
from app.alerting.store import AlertRun, history, preview, run_alerts
from app.cli_table import format_table, printable
from app.config import get_settings
from app.db import get_session_factory
from app.log_config import configure_logging
from app.models import Alert, AlertKind, Organisation


def show_preview(session: Session, org_id: int, kind: AlertKind | None, html: bool) -> str:
    if session.get(Organisation, org_id) is None:
        raise LookupError(f"No organisation with id {org_id}.")
    found = preview(session, org_id, get_settings(), kind)
    if found is None:
        return "Nothing to send: every alertable match has already been covered."
    chosen, email, items = found
    body = email.html if html else email.text
    return (
        f"Preview ({chosen.value} alert, {items} matches). Nothing was saved or sent.\n"
        f"Subject: {email.subject}\n\n{body}"
    )


def show_runs(runs: Sequence[AlertRun], names: dict[int, str]) -> str:
    if not runs:
        return "No organisations yet. Load the demo ones with: python -m app.seed"
    rows = [
        (r.organisation_id, names.get(r.organisation_id, "?"),
         r.created.value if r.created else "-", r.items, r.sent, r.failed)
        for r in runs
    ]  # fmt: skip
    table = format_table(["id", "organisation", "new alert", "matches", "sent", "failed"], rows)
    return f"{table}\n\nSee the emails at http://127.0.0.1:8025 (Mailpit)."


def show_history(session: Session, org_id: int, show: int | None) -> str:
    org = session.get(Organisation, org_id)
    if org is None:
        raise LookupError(f"No organisation with id {org_id}.")
    if show is not None:
        alert = session.get(Alert, show)
        if alert is None or alert.organisation_id != org_id:
            raise LookupError(f"No alert {show} for organisation {org_id}.")
        return f"Subject: {alert.subject}\nTo: {alert.recipient}\n\n{alert.body_text}"
    rows = [
        (a.id, a.kind, a.status, count, a.attempts,
         a.sent_at.strftime("%Y-%m-%d %H:%M UTC") if a.sent_at else "",
         printable(a.subject, 60), printable(a.last_error or "", 40))
        for a, count in history(session, org_id)
    ]  # fmt: skip
    if not rows:
        return f"No alerts yet for {printable(org.name)}."
    headers = ["id", "kind", "status", "matches", "tries", "sent", "subject", "error"]
    return f"{printable(org.name)}\n\n{format_table(headers, rows)}"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Plain-English email alerts.")
    commands = parser.add_subparsers(dest="command", required=True)
    show = commands.add_parser("preview", help="show the email that is due, send nothing")
    show.add_argument("--org", type=int, required=True, metavar="ID")
    show.add_argument("--kind", choices=[k.value for k in AlertKind], help="force a kind")
    show.add_argument("--html", action="store_true", help="print the HTML body instead")
    for name, text in (("send", "send first summaries and immediate alerts"),
                       ("digest", "send the weekly digest now")):  # fmt: skip
        command = commands.add_parser(name, help=text)
        command.add_argument("--org", type=int, metavar="ID", help="only this organisation")
    past = commands.add_parser("history", help="alerts already sent to an organisation")
    past.add_argument("--org", type=int, required=True, metavar="ID")
    past.add_argument("--show", type=int, metavar="ALERT_ID", help="print one alert's text")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    settings = get_settings()
    configure_logging(settings.log_level)
    factory = get_session_factory()
    try:
        if args.command in {"send", "digest"}:
            with factory() as session:
                names = dict(session.execute(select(Organisation.id, Organisation.name)).all())
            if args.org is not None and args.org not in names:
                raise LookupError(f"No organisation with id {args.org}.")
            kind = AlertKind.DIGEST if args.command == "digest" else None
            runs = run_alerts(factory, settings, SmtpMailer(settings), kind=kind,
                              organisation_ids=[args.org] if args.org else None)  # fmt: skip
            print(show_runs(runs, names))
            return 1 if any(r.failed for r in runs) else 0
        with factory() as session:
            if args.command == "preview":
                kind = AlertKind(args.kind) if args.kind else None
                print(show_preview(session, args.org, kind, args.html))
            else:
                print(show_history(session, args.org, args.show))
    except LookupError as exc:
        print(exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
