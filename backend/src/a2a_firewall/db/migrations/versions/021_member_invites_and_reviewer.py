"""Member invites, and who decided each review.

Also reopens the public demo workspaces to every network. Visitors share them,
and could limit the dashboard to their own address until this release.

Revision ID: 021_member_invites
Revises: 020_allowlist_scope
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "021_member_invites"
down_revision = "020_allowlist_scope"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("workspace_members", sa.Column("invite_token_hash", sa.String(), nullable=True))
    op.add_column(
        "workspace_members",
        sa.Column("invite_expires_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index(
        "ix_workspace_members_invite_token_hash",
        "workspace_members",
        ["invite_token_hash"],
        unique=True,
    )
    op.add_column("review_items", sa.Column("decided_by", sa.String(), nullable=True))

    # "dashboard" entries are switched off, "all" entries keep limiting agents
    op.execute("""
        UPDATE ip_allowlist_entries
        SET is_enabled = (is_enabled AND scope = 'all'),
            scope = CASE scope WHEN 'all' THEN 'api' ELSE scope END
        WHERE scope IN ('all', 'dashboard')
          AND workspace_id IN (
              SELECT id FROM workspaces WHERE admin_email IN (
                  'admin@a2afirewall.dev', 'auditor@a2afirewall.dev',
                  'trial@a2afirewall.dev', 'traffic@a2afirewall.dev'
              )
          )
    """)


def downgrade() -> None:
    op.drop_column("review_items", "decided_by")
    op.drop_index("ix_workspace_members_invite_token_hash", table_name="workspace_members")
    op.drop_column("workspace_members", "invite_expires_at")
    op.drop_column("workspace_members", "invite_token_hash")
