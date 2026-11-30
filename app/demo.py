"""Get a working demo with one command, and help run a live demo.

Usage (normally through make, which runs these in the worker container):
    python -m app.demo setup      < password   load everything; create the demo login
    python -m app.demo reset                   fresh demo businesses, matches and emails
    python -m app.demo tip                     a real, recent KEV product to add live
    python -m app.demo password   < password   set a new password for the demo login

The demo login's password is read from standard input (make generates it and keeps
it in the git-ignored data/private/demo-login.txt), never from the command line, where
it would end up in shell history and the process list.

Demo data is refused when ENVIRONMENT=production.
"""

import argparse
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session, sessionmaker

from app.alerting.mailer import SmtpMailer
from app.alerting.store import run_alerts
from app.auth.users import UserError, create_user, find_user, set_password
from app.collect import run_named
from app.collectors import COLLECTORS
from app.config import Settings, get_settings
from app.db import get_session_factory
from app.inventory import ALIAS_FILE, DEMO_FILE
from app.inventory.normalise import normalise
from app.inventory.schemas import AliasFile, InventoryFile, read_toml
from app.inventory.store import (
    import_inventory,
    load_alias_table,
    replace_aliases,
)
from app.log_config import configure_logging
from app.matching.store import match_all
from app.models import (
    Alert,
    Asset,
    FeedRun,
    FeedSource,
    Match,
    Organisation,
    Role,
    RunStatus,
    Threat,
)
from app.security_log import security_event

DEMO_EMAIL = "demo@threatlens.example"
FRESH_HOURS = 6  # don't re-download feeds that were collected this recently
TIP_DAYS = 30  # a KEV entry this new scores 70+, so it is emailed straight away


# ------------------------------------------------------------------ steps


def load_demo_data(factory: sessionmaker[Session]) -> int:
    """Aliases plus the three fictional businesses. Returns how many were created."""
    aliases = read_toml(ALIAS_FILE, AliasFile)
    demo = read_toml(DEMO_FILE, InventoryFile)
    with factory() as db, db.begin():
        replace_aliases(db, aliases)
        return len(import_inventory(db, demo).organisations_created)


def feeds_are_fresh(factory: sessionmaker[Session], now: datetime | None = None) -> bool:
    """True if KEV was collected successfully in the last FRESH_HOURS hours."""
    with factory() as db:
        last = db.scalar(
            select(func.max(FeedRun.finished_at)).where(
                FeedRun.source == FeedSource.CISA_KEV, FeedRun.status == RunStatus.SUCCESS
            )
        )
    return last is not None and (now or datetime.now(UTC)) - last < timedelta(hours=FRESH_HOURS)


def collect_if_stale(factory: sessionmaker[Session], settings: Settings) -> str:
    if feeds_are_fresh(factory):
        return f"Feeds: collected in the last {FRESH_HOURS} hours, not downloading again."
    summaries = run_named(list(COLLECTORS), settings)
    return "Feeds: " + ", ".join(f"{s.source} {s.status.value}" for s in summaries) + "."


def demo_login_exists(factory: sessionmaker[Session]) -> bool:
    with factory() as db:
        return find_user(db, DEMO_EMAIL) is not None


def store_demo_login(factory: sessionmaker[Session]) -> None:
    """Create the demo admin with the password from standard input.

    Returns nothing on purpose: no value derived from the password is ever printed.
    """
    with factory() as db, db.begin():
        create_user(db, DEMO_EMAIL, read_password(), Role.ADMIN)
    security_event("user_created", user=DEMO_EMAIL, by="make demo")


@dataclass(frozen=True)
class Tip:
    vendor: str
    product: str
    cve: str
    title: str
    added: datetime
    ransomware: bool


def demo_tip(db: Session, now: datetime | None = None, days: int = TIP_DAYS) -> Tip | None:
    """The newest KEV product that no demo business runs yet.

    Adding it to a demo business in the dashboard creates a fresh, high-scoring match,
    so `make alerts` sends an immediate alert: a live demo with real data.
    """
    since = (now or datetime.now(UTC)) - timedelta(days=days)
    table = load_alias_table(db)
    taken = {
        (c.vendor, c.product)
        for c in (table.resolve(v, p) for v, p in db.execute(select(Asset.vendor, Asset.product)))
    }
    rows = db.execute(
        select(Threat.vendor, Threat.product, Threat.external_id, Threat.title,
               Threat.published_at, Threat.ransomware_flag)
        .where(Threat.source == FeedSource.CISA_KEV, Threat.published_at >= since)
        .order_by(Threat.ransomware_flag.desc(), Threat.published_at.desc(), Threat.id)
    )  # fmt: skip
    for vendor, product, cve, title, added, ransomware in rows:
        if not vendor or not product or normalise(product) == "multiple products":
            continue
        canonical = table.resolve(vendor, product)
        if (canonical.vendor, canonical.product) not in taken:
            return Tip(vendor, product, cve, title, added, ransomware)
    return None


def describe_tip(tip: Tip | None) -> str:
    if tip is None:
        return (f"No new KEV product in the last {TIP_DAYS} days that the demo businesses "
                "don't already run. Try again after the next KEV update.")  # fmt: skip
    note = " Ransomware gangs use it, so it scores even higher." if tip.ransomware else ""
    return (
        f"Live demo tip: add this asset to any demo business in the dashboard:\n"
        f"  Vendor:  {tip.vendor}\n  Product: {tip.product}\n"
        f"It matches {tip.cve} ({tip.title}), added to KEV on {tip.added:%-d %b %Y}.{note}\n"
        f"Then run `make alerts`: an immediate alert lands in Mailpit."
    )


# ------------------------------------------------------------------ commands


def setup(factory: sessionmaker[Session], settings: Settings) -> list[str]:
    """Demo data, feeds, matches and first emails. Safe to run again."""
    lines = [f"Demo businesses: {load_demo_data(factory)} created (3 fictional NT businesses)."]
    lines.append(collect_if_stale(factory, settings))
    summaries = match_all(factory, settings)
    lines.append(f"Matching: {sum(s.total for s in summaries)} matches, "
                 f"{sum(s.needs_review for s in summaries)} need review.")  # fmt: skip
    runs = run_alerts(factory, settings, SmtpMailer(settings))
    lines.append(f"Emails sent to Mailpit: {sum(r.sent for r in runs)}.")
    return lines


def reset(factory: sessionmaker[Session], settings: Settings) -> list[str]:
    """Start the demo again, keeping the demo businesses (and their ids).

    Their matches, reviews and alert history are cleared, and their details and assets
    go back to app/data/demo_organisations.toml (assets added during a demo are
    removed). Real organisations are not touched.
    """
    with factory() as db, db.begin():
        demo_ids = list(db.scalars(select(Organisation.id).where(Organisation.is_demo)))
        alerts = db.execute(delete(Alert).where(Alert.organisation_id.in_(demo_ids))).rowcount
        matches = db.execute(delete(Match).where(Match.organisation_id.in_(demo_ids))).rowcount
        real = db.scalar(select(func.count()).select_from(Organisation)
                         .where(~Organisation.is_demo)) or 0  # fmt: skip
    created = load_demo_data(factory)
    with factory() as db:
        demo_ids = list(db.scalars(select(Organisation.id).where(Organisation.is_demo)))
    summaries = match_all(factory, settings, demo_ids)
    runs = run_alerts(factory, settings, SmtpMailer(settings), organisation_ids=demo_ids)
    return [
        f"Cleared {matches or 0} matches and {alerts or 0} alerts; demo businesses restored"
        + (f" ({created} re-created)." if created else "."),
        f"Matching: {sum(s.total for s in summaries)} matches.",
        f"First-summary emails sent to Mailpit: {sum(r.sent for r in runs)}.",
        f"Real organisations untouched: {real}.",
    ]


def set_demo_password(factory: sessionmaker[Session]) -> None:
    """Give the demo login the password from standard input (ends its sessions)."""
    with factory() as db, db.begin():
        user = find_user(db, DEMO_EMAIL)
        if user is None:
            raise UserError("there is no demo login yet; run make demo")
        set_password(db, user, read_password())
    security_event("password_changed", user=DEMO_EMAIL, by="make demo-password")


def read_password() -> str:
    password = sys.stdin.readline().strip()
    if not password:
        raise ValueError("expected the demo password on standard input")
    return password


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Set up and run the ThreatLens NT demo.")
    parser.add_argument("command", choices=["setup", "reset", "tip", "password"])
    args = parser.parse_args(argv)

    settings = get_settings()
    configure_logging(settings.log_level)
    if args.command in {"setup", "reset"} and settings.environment == "production":
        print("Refusing to load demo businesses when ENVIRONMENT=production.", file=sys.stderr)
        return 1
    factory = get_session_factory()
    try:
        if args.command == "setup":
            existed = demo_login_exists(factory)
            if not existed:
                store_demo_login(factory)  # first, so a missing password fails fast
            lines = setup(factory, settings)
            lines.append(f"Demo login {DEMO_EMAIL}: {'already exists' if existed else 'created'}.")
            with factory() as db:
                lines += ["", describe_tip(demo_tip(db))]
        elif args.command == "reset":
            lines = reset(factory, settings)
        elif args.command == "tip":
            with factory() as db:
                lines = [describe_tip(demo_tip(db))]
        else:
            set_demo_password(factory)
            lines = [f"New password set for {DEMO_EMAIL}."]
    except ValueError as exc:  # includes UserError (a weak password, no demo login)
        print(f"Refused: {exc}", file=sys.stderr)
        return 1
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
