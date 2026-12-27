"""Record when each workspace key was made.

It stays empty for existing keys. Those were given out at every sign-in, so each
is replaced once more, the next time its owner signs in. After that, only the
owner can replace it.

Revision ID: 022_stable_workspace_key
Revises: 021_member_invites
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "022_stable_workspace_key"
down_revision = "021_member_invites"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "workspaces", sa.Column("api_key_created_at", sa.DateTime(timezone=True), nullable=True)
    )


def downgrade() -> None:
    op.drop_column("workspaces", "api_key_created_at")
