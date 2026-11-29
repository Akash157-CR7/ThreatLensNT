"""matches: which threats affect which assets, with confidence, risk score and status.

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-29
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Frozen copies of the enums in app/models/match.py (a test checks they agree).
METHODS = ("exact", "component", "description", "fuzzy", "text")
STATUSES = ("matched", "needs_review", "confirmed", "dismissed")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


def upgrade() -> None:
    op.create_table(
        "matches",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("organisation_id", sa.Integer(), nullable=False),
        sa.Column("asset_id", sa.Integer(), nullable=False),
        sa.Column("threat_id", sa.Integer(), nullable=False),
        sa.Column("method", sa.String(length=16), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("score", sa.SmallInteger(), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("reason", sa.String(length=500), nullable=False),
        sa.Column(
            "first_matched_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "last_matched_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(_in("method", METHODS), name=op.f("ck_matches_method_valid")),
        sa.CheckConstraint(_in("status", STATUSES), name=op.f("ck_matches_status_valid")),
        sa.CheckConstraint(
            "confidence >= 0 AND confidence <= 1", name=op.f("ck_matches_confidence_range")
        ),
        sa.CheckConstraint("score >= 0 AND score <= 100", name=op.f("ck_matches_score_range")),
        sa.ForeignKeyConstraint(
            ["organisation_id"],
            ["organisations.id"],
            name=op.f("fk_matches_organisation_id_organisations"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["asset_id"],
            ["assets.id"],
            name=op.f("fk_matches_asset_id_assets"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["threat_id"],
            ["threats.id"],
            name=op.f("fk_matches_threat_id_threats"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_matches")),
        sa.UniqueConstraint("asset_id", "threat_id", name="uq_matches_asset_id_threat_id"),
    )
    op.create_index(op.f("ix_matches_organisation_id"), "matches", ["organisation_id"])
    op.create_index(op.f("ix_matches_threat_id"), "matches", ["threat_id"])


def downgrade() -> None:
    op.drop_index(op.f("ix_matches_threat_id"), table_name="matches")
    op.drop_index(op.f("ix_matches_organisation_id"), table_name="matches")
    op.drop_table("matches")
