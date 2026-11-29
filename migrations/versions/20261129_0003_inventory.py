"""Inventory tables: organisations, assets, vendor_aliases, product_aliases.

- organisations: the businesses we watch over (is_demo marks fictional seed data).
- assets: the software/devices each business runs, stored as the business wrote it.
- vendor_aliases / product_aliases: normalised alternative names, scoped by vendor.

Revision ID: 0003
Revises: 0002
Create Date: 2026-11-29
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

CATEGORIES = (
    "os", "office", "email", "browser", "firewall", "router", "wifi", "nas", "backup",
    "remote-access", "security", "website", "accounting", "pos", "mobile", "other",
)  # fmt: skip


def upgrade() -> None:
    op.create_table(
        "organisations",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("sector", sa.String(length=100), nullable=False),
        sa.Column("town", sa.String(length=100), nullable=False),
        sa.Column("contact_email", sa.String(length=320), nullable=False),
        sa.Column("is_demo", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_organisations")),
        sa.UniqueConstraint("name", name=op.f("uq_organisations_name")),
    )

    allowed = ", ".join(f"'{c}'" for c in CATEGORIES)
    op.create_table(
        "assets",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("organisation_id", sa.Integer(), nullable=False),
        sa.Column("vendor", sa.String(length=255), nullable=False),
        sa.Column("product", sa.String(length=255), nullable=False),
        sa.Column("version", sa.String(length=100), nullable=True),
        sa.Column("category", sa.String(length=32), nullable=True),
        sa.Column("notes", sa.Text(), nullable=True),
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
        sa.CheckConstraint(f"category IN ({allowed})", name=op.f("ck_assets_category_valid")),
        sa.ForeignKeyConstraint(
            ["organisation_id"],
            ["organisations.id"],
            name=op.f("fk_assets_organisation_id_organisations"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_assets")),
        sa.UniqueConstraint(
            "organisation_id",
            "vendor",
            "product",
            "version",
            name="uq_assets_org_vendor_product_version",
            postgresql_nulls_not_distinct=True,
        ),
    )
    op.create_index(op.f("ix_assets_organisation_id"), "assets", ["organisation_id"])

    op.create_table(
        "vendor_aliases",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("alias", sa.String(length=255), nullable=False),
        sa.Column("vendor", sa.String(length=255), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_vendor_aliases")),
        sa.UniqueConstraint("alias", name=op.f("uq_vendor_aliases_alias")),
    )

    op.create_table(
        "product_aliases",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("vendor", sa.String(length=255), nullable=True),
        sa.Column("alias", sa.String(length=255), nullable=False),
        sa.Column("canonical_vendor", sa.String(length=255), nullable=False),
        sa.Column("canonical_product", sa.String(length=255), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_product_aliases")),
        sa.UniqueConstraint(
            "vendor",
            "alias",
            name="uq_product_aliases_vendor_alias",
            postgresql_nulls_not_distinct=True,
        ),
    )


def downgrade() -> None:
    op.drop_table("product_aliases")
    op.drop_table("vendor_aliases")
    op.drop_index(op.f("ix_assets_organisation_id"), table_name="assets")
    op.drop_table("assets")
    op.drop_table("organisations")
