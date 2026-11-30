"""Dashboard: users, sessions, login attempts, ATT&CK context, match reviewer.

Also allows "mitre_attack" as a feed_runs source, so ATT&CK syncs show on the
feed-health page.

Revision ID: 0006
Revises: 0005
Create Date: 2026-11-30
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Frozen copies (a test checks they agree with the models).
ROLES = ("admin", "viewer")
OLD_SOURCES = ("cisa_kev", "threatfox", "asd_acsc")
SOURCES = (*OLD_SOURCES, "mitre_attack")


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


def _now() -> sa.TextClause:
    return sa.text("now()")


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("email", sa.String(length=320), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=False),
        sa.Column("role", sa.String(length=16), nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=_now(), nullable=False),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(_in("role", ROLES), name=op.f("ck_users_role_valid")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_users")),
        sa.UniqueConstraint("email", name=op.f("uq_users_email")),
    )
    op.create_table(
        "user_sessions",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("user_id", sa.Integer(), nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=False),
        sa.Column("csrf_token", sa.String(length=64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=_now(), nullable=False),
        sa.Column(
            "last_seen_at", sa.DateTime(timezone=True), server_default=_now(), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name=op.f("fk_user_sessions_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_user_sessions")),
        sa.UniqueConstraint("token_hash", name=op.f("uq_user_sessions_token_hash")),
    )  # fmt: skip
    op.create_index(op.f("ix_user_sessions_user_id"), "user_sessions", ["user_id"])
    op.create_table(
        "login_attempts",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("email", sa.String(length=320), nullable=False),
        sa.Column("ip", sa.String(length=45), nullable=False),
        sa.Column("succeeded", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=_now(), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_login_attempts")),
    )
    op.create_index(op.f("ix_login_attempts_created_at"), "login_attempts", ["created_at"])
    op.create_index("ix_login_attempts_email_created_at", "login_attempts", ["email", "created_at"])
    op.create_index("ix_login_attempts_ip_created_at", "login_attempts", ["ip", "created_at"])

    op.create_table(
        "attack_software",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("attack_id", sa.String(length=16), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("aliases", postgresql.ARRAY(sa.String(length=255)), nullable=False),
        sa.Column("url", sa.String(length=500), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_attack_software")),
        sa.UniqueConstraint("attack_id", name=op.f("uq_attack_software_attack_id")),
    )
    op.create_table(
        "attack_software_techniques",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("software_id", sa.Integer(), nullable=False),
        sa.Column("technique_id", sa.String(length=16), nullable=False),
        sa.Column("technique_name", sa.String(length=255), nullable=False),
        sa.Column("url", sa.String(length=500), nullable=False),
        sa.ForeignKeyConstraint(
            ["software_id"], ["attack_software.id"],
            name=op.f("fk_attack_software_techniques_software_id_attack_software"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_attack_software_techniques")),
        sa.UniqueConstraint(
            "software_id", "technique_id",
            name="uq_attack_software_techniques_software_technique",
        ),
    )  # fmt: skip
    op.create_index(
        op.f("ix_attack_software_techniques_software_id"),
        "attack_software_techniques",
        ["software_id"],
    )

    op.add_column("matches", sa.Column("reviewed_by_id", sa.Integer(), nullable=True))
    op.create_foreign_key(
        op.f("fk_matches_reviewed_by_id_users"), "matches", "users",
        ["reviewed_by_id"], ["id"], ondelete="SET NULL",
    )  # fmt: skip

    op.drop_constraint(op.f("ck_feed_runs_source_valid"), "feed_runs", type_="check")
    op.create_check_constraint(
        op.f("ck_feed_runs_source_valid"), "feed_runs", _in("source", SOURCES)
    )


def downgrade() -> None:
    op.execute("DELETE FROM feed_runs WHERE source = 'mitre_attack'")
    op.drop_constraint(op.f("ck_feed_runs_source_valid"), "feed_runs", type_="check")
    op.create_check_constraint(
        op.f("ck_feed_runs_source_valid"), "feed_runs", _in("source", OLD_SOURCES)
    )
    op.drop_constraint(op.f("fk_matches_reviewed_by_id_users"), "matches", type_="foreignkey")
    op.drop_column("matches", "reviewed_by_id")
    op.drop_index(
        op.f("ix_attack_software_techniques_software_id"), table_name="attack_software_techniques"
    )
    op.drop_table("attack_software_techniques")
    op.drop_table("attack_software")
    op.drop_index("ix_login_attempts_ip_created_at", table_name="login_attempts")
    op.drop_index("ix_login_attempts_email_created_at", table_name="login_attempts")
    op.drop_index(op.f("ix_login_attempts_created_at"), table_name="login_attempts")
    op.drop_table("login_attempts")
    op.drop_index(op.f("ix_user_sessions_user_id"), table_name="user_sessions")
    op.drop_table("user_sessions")
    op.drop_table("users")
