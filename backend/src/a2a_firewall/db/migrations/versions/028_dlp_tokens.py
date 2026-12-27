"""Tokenized values are stored, encrypted, instead of only kept in the server's memory.

Revision ID: 028_dlp_tokens
Revises: 027_workspace_indicators
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import UUID

revision = "028_dlp_tokens"
down_revision = "027_workspace_indicators"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "dlp_tokens",
        sa.Column(
            "workspace_id",
            UUID(as_uuid=True),
            sa.ForeignKey("workspaces.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("token", sa.String, primary_key=True),
        sa.Column("key_id", sa.String, nullable=False),
        sa.Column("nonce", sa.LargeBinary, nullable=False),
        sa.Column("ciphertext", sa.LargeBinary, nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_dlp_tokens_expires_at", "dlp_tokens", ["expires_at"])


def downgrade() -> None:
    op.drop_table("dlp_tokens")
