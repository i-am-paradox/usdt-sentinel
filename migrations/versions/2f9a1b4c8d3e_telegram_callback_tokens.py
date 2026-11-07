"""telegram_callback_tokens

Revision ID: 2f9a1b4c8d3e
Revises: 1e8832053e02
Create Date: 2026-10-14 23:51:00.000000


"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "2f9a1b4c8d3e"
down_revision: str | Sequence[str] | None = "1e8832053e02"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Upgrade schema to add telegram_callback_tokens table."""
    op.create_table(
        "telegram_callback_tokens",
        sa.Column("token", sa.String(length=32), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("user_id", sa.BigInteger(), nullable=False),
        sa.Column("payload", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_used", sa.Boolean(), nullable=False, default=False),
        sa.PrimaryKeyConstraint("token"),
    )
    op.create_index(
        "ix_telegram_callback_tokens_action",
        "telegram_callback_tokens",
        ["action"],
        unique=False,
    )
    op.create_index(
        "ix_telegram_callback_tokens_user_id",
        "telegram_callback_tokens",
        ["user_id"],
        unique=False,
    )
    op.create_index(
        "ix_telegram_callback_tokens_expires_at",
        "telegram_callback_tokens",
        ["expires_at"],
        unique=False,
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_index("ix_telegram_callback_tokens_expires_at", table_name="telegram_callback_tokens")
    op.drop_index("ix_telegram_callback_tokens_user_id", table_name="telegram_callback_tokens")
    op.drop_index("ix_telegram_callback_tokens_action", table_name="telegram_callback_tokens")
    op.drop_table("telegram_callback_tokens")
