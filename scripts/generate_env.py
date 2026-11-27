"""Create a local .env from .env.example, replacing placeholder passwords with random ones.

Usage: python scripts/generate_env.py
Refuses to overwrite an existing .env, and makes the new file readable only by you.
"""

import os
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / ".env.example"
TARGET = ROOT / ".env"
PLACEHOLDER_PREFIX = "change-me"


def render(example_text: str) -> str:
    """Return the example file with every `KEY=change-me...` value replaced by a random secret."""
    lines = []
    for line in example_text.splitlines():
        key, sep, value = line.partition("=")
        if sep and not line.lstrip().startswith("#") and value.startswith(PLACEHOLDER_PREFIX):
            line = f"{key}={secrets.token_urlsafe(32)}"
        lines.append(line)
    return "\n".join(lines) + "\n"


def main() -> int:
    """Write .env, or exit with an error if it already exists."""
    if TARGET.exists():
        print(".env already exists; not overwriting it. Delete it first to regenerate.")
        return 1
    # O_EXCL: fail rather than overwrite; 0o600: owner read/write only.
    fd = os.open(TARGET, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(render(EXAMPLE.read_text(encoding="utf-8")))
    print("Created .env with random passwords (permissions 600).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
