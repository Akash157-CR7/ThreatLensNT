"""Baseline: empty starting point for the schema.

Proves the migration pipeline works end to end. Real tables (feed_runs, threats,
organisations, ...) arrive in later revisions.

Revision ID: 0001
Revises:
Create Date: 2026-11-28
"""

from collections.abc import Sequence

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Nothing to create yet."""


def downgrade() -> None:
    """Nothing to remove yet."""
