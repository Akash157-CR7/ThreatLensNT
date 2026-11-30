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

from app.auth.users import UserError, create_user, disable_user, find_user, set_password
from app.cli_table import format_table
from app.config import get_settings
from app.db import get_session_factory
from app.log_config import configure_logging
from app.models import Role, User


def ask_password() -> str:
    """Prompt twice without echoing; refuse if the two entries differ."""
    first = getpass.getpass("New password (12+ characters): ")
    if getpass.getpass("Type it again: ") != first:
        raise UserError("the two passwords did not match")
    return first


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
    commands.add_parser("list", help="list users")
    for name, text in (("password", "set a new password (signs them out everywhere)"),
                       ("disable", "stop a user signing in")):  # fmt: skip
        command = commands.add_parser(name, help=text)
        command.add_argument("--email", required=True)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    configure_logging(get_settings().log_level)
    with get_session_factory()() as db:
        try:
            if args.command == "list":
                print(list_users(db))
                return 0
            if args.command == "create":
                user = create_user(db, args.email, ask_password(), Role(args.role))
                message = f"Created {user.role} {user.email}. Sign in at http://127.0.0.1:8000"
            else:
                user = find_user(db, args.email)
                if user is None:
                    raise UserError(f"no user with email {args.email.strip().lower()}")
                if args.command == "password":
                    set_password(db, user, ask_password())
                    message = f"Password changed for {user.email}; their sessions were ended."
                else:
                    disable_user(db, user)
                    message = f"Disabled {user.email}; their sessions were ended."
            db.commit()
        except UserError as exc:
            print(f"Refused: {exc}", file=sys.stderr)
            return 1
    print(message)
    return 0


if __name__ == "__main__":
    sys.exit(main())
