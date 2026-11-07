"""public_release_controls

Revision ID: 3a8c5d2e7f1b
Revises: 2f9a1b4c8d3e
Create Date: 2026-10-15 12:00:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "3a8c5d2e7f1b"
down_revision: str | Sequence[str] | None = "2f9a1b4c8d3e"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema to add public release control tables."""
    # 1. rate_limit_entries
    op.create_table(
        "rate_limit_entries",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("identifier", sa.String(length=64), nullable=False),
        sa.Column("scope", sa.String(length=32), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_rate_limit_entries_identifier",
        "rate_limit_entries",
        ["identifier"],
        unique=False,
    )
    op.create_index(
        "ix_rate_limit_entries_scope",
        "rate_limit_entries",
        ["scope"],
        unique=False,
    )
    op.create_index(
        "ix_rate_limit_entries_created_at",
        "rate_limit_entries",
        ["created_at"],
        unique=False,
    )

    # 2. active_verification_locks
    op.create_table(
        "active_verification_locks",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("user_id", sa.BigInteger(), nullable=False),
        sa.Column("tx_hash", sa.String(length=66), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_active_verification_locks_user_id",
        "active_verification_locks",
        ["user_id"],
        unique=False,
    )
    op.create_index(
        "ix_active_verification_locks_expires_at",
        "active_verification_locks",
        ["expires_at"],
        unique=False,
    )

    # 3. system_kill_switches
    op.create_table(
        "system_kill_switches",
        sa.Column("feature_key", sa.String(length=64), nullable=False),
        sa.Column("is_killed", sa.Boolean(), nullable=False, default=False),
        sa.Column("reason", sa.String(length=255), nullable=True),
        sa.Column("updated_by", sa.BigInteger(), nullable=True),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("feature_key"),
    )

    # 4. verification_cache_entries
    op.create_table(
        "verification_cache_entries",
        sa.Column("tx_hash", sa.String(length=66), nullable=False),
        sa.Column("is_finalized", sa.Boolean(), nullable=False, default=True),
        sa.Column("result_payload", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("tx_hash"),
    )
    op.create_index(
        "ix_verification_cache_entries_expires_at",
        "verification_cache_entries",
        ["expires_at"],
        unique=False,
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index(
        "ix_verification_cache_entries_expires_at",
        table_name="verification_cache_entries",
    )
    op.drop_table("verification_cache_entries")

    op.drop_table("system_kill_switches")

    op.drop_index("ix_active_verification_locks_expires_at", table_name="active_verification_locks")
    op.drop_index("ix_active_verification_locks_user_id", table_name="active_verification_locks")
    op.drop_table("active_verification_locks")

    op.drop_index("ix_rate_limit_entries_created_at", table_name="rate_limit_entries")
    op.drop_index("ix_rate_limit_entries_scope", table_name="rate_limit_entries")
    op.drop_index("ix_rate_limit_entries_identifier", table_name="rate_limit_entries")
    op.drop_table("rate_limit_entries")
