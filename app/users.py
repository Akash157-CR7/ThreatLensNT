"""Manage dashboard users.

Usage:
    python -m app.users create --email you@example.com [--role viewer]
    python -m app.users list
    python -m app.users password --email you@example.com
    python -m app.users disable --email you@example.com
In Docker:  make user EMAIL=you@example.com

Passwords are typed at a hidden prompt, never given as arguments: arguments end up in
shell history and are visible to other users in the process list.

Exit codes: 0 success, 1 refused (e.g. weak password, unknown user), 2 bad arguments.
"""

import argparse
import getpass
import sys
from collections.abc import Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.pwned import breach_count
from app.auth.users import UserError, create_user, disable_user, find_user, set_password
from app.cli_table import format_table
from app.collectors.http import FetchError, build_client
from app.config import Settings, get_settings
from app.db import get_session_factory
from app.log_config import configure_logging
from app.models import Role, User
from app.security_log import security_event


def ask_password(settings: Settings) -> str:
    """Prompt twice without echoing; refuse mismatches and breached passwords."""
    first = getpass.getpass("New password (12+ characters): ")
    if getpass.getpass("Type it again: ") != first:
        raise UserError("the two passwords did not match")
    refuse_breached(first, settings)
    return first


def refuse_breached(password: str, settings: Settings) -> None:
    """Refuse a password found in known data breaches (NIST SP 800-63B blocklist).

    If Have I Been Pwned can't be reached, warn and carry on: an offline machine must
    still be able to create users. Set PWNED_PASSWORDS_CHECK=false to skip entirely.
    """
    if not settings.pwned_passwords_check:
        return
    try:
        with build_client(settings) as client:
            count = breach_count(password, client, settings.pwned_passwords_url)
    except FetchError:
        print("Warning: couldn't reach Have I Been Pwned, so the breached-password check "
              "was skipped.", file=sys.stderr)  # fmt: skip
        return
    if count:
        raise UserError(f"this password has appeared in {count:,} data breaches; choose another")


def list_users(db: Session) -> str:
    users = db.scalars(select(User).order_by(User.id)).all()
    if not users:
        return "No users yet. Add one with: make user EMAIL=you@example.com"
    rows = [
        (u.id, u.email, u.role, "yes" if u.is_active else "no",
         u.last_login_at.strftime("%Y-%m-%d %H:%M UTC") if u.last_login_at else "")
        for u in users
    ]  # fmt: skip
    return format_table(["id", "email", "role", "active", "last sign-in"], rows)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Manage dashboard users.")
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create", help="add a user (asks for a password)")
    create.add_argument("--email", required=True)
    create.add_argument("--role", choices=[r.value for r in Role], default=Role.ADMIN.value)
    create.set_defaults(event="user_created")  # name used in the security log
    commands.add_parser("list", help="list users")
    for name, text, event in (
        ("password", "set a new password (signs them out everywhere)", "password_changed"),
        ("disable", "stop a user signing in", "user_disabled"),
    ):
        command = commands.add_parser(name, help=text)
        command.add_argument("--email", required=True)
        command.set_defaults(event=event)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    settings = get_settings()
    configure_logging(settings.log_level)
    with get_session_factory()() as db:
        try:
            if args.command == "list":
                print(list_users(db))
                return 0
            if args.command == "create":
                user = create_user(db, args.email, ask_password(settings), Role(args.role))
                message = f"Created {user.role} {user.email}. Sign in at http://127.0.0.1:8000"
            else:
                user = find_user(db, args.email)
                if user is None:
                    raise UserError(f"no user with email {args.email.strip().lower()}")
                if args.command == "password":
                    set_password(db, user, ask_password(settings))
                    message = f"Password changed for {user.email}; their sessions were ended."
                else:
                    disable_user(db, user)
                    message = f"Disabled {user.email}; their sessions were ended."
            db.commit()
            security_event(args.event, user=user.email, by="command line")
        except UserError as exc:
            print(f"Refused: {exc}", file=sys.stderr)
            return 1
    print(message)
    return 0


if __name__ == "__main__":
    sys.exit(main())
