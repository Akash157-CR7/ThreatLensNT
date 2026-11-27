"""Feed collection tables: feed_runs, threats, iocs.

- feed_runs: one row per collector run (status, counts, sanitised error).
- threats: normalised KEV vulnerabilities and ASD alerts/advisories (matchable).
- iocs: ThreatFox indicators of compromise (context only, never matched).

Each (source, external_id) pair is unique, which makes collection idempotent.

Revision ID: 0002
Revises: 0001
Create Date: 2026-11-28
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "feed_runs",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("items_seen", sa.Integer(), nullable=False),
        sa.Column("items_new", sa.Integer(), nullable=False),
        sa.Column("items_updated", sa.Integer(), nullable=False),
        sa.Column("items_invalid", sa.Integer(), nullable=False),
        sa.Column("error", sa.String(length=500), nullable=True),
        sa.CheckConstraint(
            "source IN ('cisa_kev', 'threatfox', 'asd_acsc')",
            name=op.f("ck_feed_runs_source_valid"),
        ),
        sa.CheckConstraint(
            "status IN ('running', 'success', 'partial', 'failed', 'skipped')",
            name=op.f("ck_feed_runs_status_valid"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_feed_runs")),
    )
    op.create_index("ix_feed_runs_source_started_at", "feed_runs", ["source", "started_at"])

    op.create_table(
        "threats",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("external_id", sa.String(length=512), nullable=False),
        sa.Column("threat_type", sa.String(length=16), nullable=False),
        sa.Column("title", sa.String(length=500), nullable=False),
        sa.Column("vendor", sa.String(length=255), nullable=True),
        sa.Column("product", sa.String(length=255), nullable=True),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("required_action", sa.Text(), nullable=True),
        sa.Column("severity", sa.String(length=16), nullable=True),
        sa.Column("ransomware_flag", sa.Boolean(), nullable=False),
        sa.Column("cve_ids", postgresql.ARRAY(sa.String(length=32)), nullable=False),
        sa.Column("reference_url", sa.String(length=2048), nullable=True),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("due_date", sa.Date(), nullable=True),
        sa.Column("raw", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("content_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "first_seen_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "threat_type IN ('vulnerability', 'alert', 'advisory')",
            name=op.f("ck_threats_threat_type_valid"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_threats")),
        sa.UniqueConstraint("source", "external_id", name="uq_threats_source_external_id"),
    )

    op.create_table(
        "iocs",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("external_id", sa.String(length=64), nullable=False),
        sa.Column("ioc", sa.Text(), nullable=False),
        sa.Column("ioc_type", sa.String(length=32), nullable=False),
        sa.Column("threat_type", sa.String(length=64), nullable=False),
        sa.Column("malware", sa.String(length=255), nullable=True),
        sa.Column("malware_printable", sa.String(length=255), nullable=True),
        sa.Column("malware_aliases", postgresql.ARRAY(sa.String(length=255)), nullable=False),
        sa.Column("confidence_level", sa.SmallInteger(), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reference_url", sa.String(length=2048), nullable=True),
        sa.Column("tags", postgresql.ARRAY(sa.String(length=255)), nullable=False),
        sa.Column("raw", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("content_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "confidence_level BETWEEN 0 AND 100", name=op.f("ck_iocs_confidence_level_range")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_iocs")),
        sa.UniqueConstraint("source", "external_id", name="uq_iocs_source_external_id"),
    )
    op.create_index(op.f("ix_iocs_malware"), "iocs", ["malware"])


def downgrade() -> None:
    op.drop_index(op.f("ix_iocs_malware"), table_name="iocs")
    op.drop_table("iocs")
    op.drop_table("threats")
    op.drop_index("ix_feed_runs_source_started_at", table_name="feed_runs")
    op.drop_table("feed_runs")
