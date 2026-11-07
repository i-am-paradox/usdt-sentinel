"""daily_balance_quotas

Revision ID: 4b9d6e3f8a2c
Revises: 3a8c5d2e7f1b
Create Date: 2026-10-16 00:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "4b9d6e3f8a2c"
down_revision: str | Sequence[str] | None = "3a8c5d2e7f1b"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema to add daily balance quota and reservation tables."""
    # 1. daily_balance_quotas
    op.create_table(
        "daily_balance_quotas",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", sa.BigInteger(), nullable=False),
        sa.Column("lookup_date", sa.Date(), nullable=False),
        sa.Column("successful_lookups", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("user_id", "lookup_date", name="uq_daily_balance_quotas_user_date"),
    )
    op.create_index(
        "ix_daily_balance_quotas_user_id",
        "daily_balance_quotas",
        ["user_id"],
        unique=False,
    )
    op.create_index(
        "ix_daily_balance_quotas_lookup_date",
        "daily_balance_quotas",
        ["lookup_date"],
        unique=False,
    )

    # 2. balance_lookup_reservations
    op.create_table(
        "balance_lookup_reservations",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", sa.BigInteger(), nullable=False),
        sa.Column("lookup_date", sa.Date(), nullable=False),
        sa.Column("status", sa.String(length=20), nullable=False, server_default="RESERVED"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finalized_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_balance_lookup_reservations_user_id",
        "balance_lookup_reservations",
        ["user_id"],
        unique=False,
    )
    op.create_index(
        "ix_balance_lookup_reservations_lookup_date",
        "balance_lookup_reservations",
        ["lookup_date"],
        unique=False,
    )
    op.create_index(
        "ix_balance_lookup_reservations_expires_at",
        "balance_lookup_reservations",
        ["expires_at"],
        unique=False,
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index(
        "ix_balance_lookup_reservations_expires_at",
        table_name="balance_lookup_reservations",
    )
    op.drop_index(
        "ix_balance_lookup_reservations_lookup_date",
        table_name="balance_lookup_reservations",
    )
    op.drop_index(
        "ix_balance_lookup_reservations_user_id",
        table_name="balance_lookup_reservations",
    )
    op.drop_table("balance_lookup_reservations")

    op.drop_index("ix_daily_balance_quotas_lookup_date", table_name="daily_balance_quotas")
    op.drop_index("ix_daily_balance_quotas_user_id", table_name="daily_balance_quotas")
    op.drop_table("daily_balance_quotas")
