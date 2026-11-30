"""Small host-side helpers for `make demo` (standard library only, so no uv needed).

Usage:
    python3 scripts/demo_helper.py password FILE [--replace]   create a random password file
    python3 scripts/demo_helper.py where FILE                  say where it is (never print it)
    python3 scripts/demo_helper.py empty-mailpit URL           delete all Mailpit messages

The password file lives in the git-ignored data/private/ folder and is readable only
by you (permissions 600). It is passed to the container on standard input, never as a
command-line argument.
"""

import argparse
import os
import secrets
import sys
import urllib.request
from pathlib import Path


def write_password(path: Path, replace: bool) -> bool:
    """Create the file with a fresh random password, unless it exists (or --replace).

    Returns whether a new password was written. The password itself is never printed:
    it would end up in terminal scrollback, or on screen in a recorded demo.
    """
    if path.exists() and not replace:
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(path, flags, 0o600)  # owner read/write only
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(secrets.token_urlsafe(18) + "\n")
    path.chmod(0o600)  # also tightens an existing file when replacing
    return True


def empty_mailpit(base_url: str) -> str:
    """Mailpit's local API: DELETE /api/v1/messages removes every message."""
    if not base_url.startswith(("http://127.0.0.1:", "http://localhost:")):
        raise SystemExit("refusing: Mailpit must be on this computer")
    # The scheme and host are checked just above: only local http reaches urlopen.
    url = f"{base_url}/api/v1/messages"
    request = urllib.request.Request(url, method="DELETE")  # noqa: S310  # nosec B310
    with urllib.request.urlopen(request, timeout=10):  # noqa: S310  # nosec B310
        pass
    return "Mailpit inbox emptied."


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    make = commands.add_parser("password")
    make.add_argument("file", type=Path)
    make.add_argument("--replace", action="store_true")
    where = commands.add_parser("where")
    where.add_argument("file", type=Path)
    mail = commands.add_parser("empty-mailpit")
    mail.add_argument("url")
    args = parser.parse_args()

    if args.command == "password":
        created = write_password(args.file, args.replace)
        print("Created a new random demo password." if created
              else "Keeping the existing demo password.")  # fmt: skip
    elif args.command == "where":
        print(f"Password:   in {args.file} (git-ignored, readable only by you).\n"
              f"            Not printed, so it can't end up in a recording: "
              f"`cat {args.file}` when you need it.")  # fmt: skip
    else:
        print(empty_mailpit(args.url))
    return 0


if __name__ == "__main__":
    sys.exit(main())
