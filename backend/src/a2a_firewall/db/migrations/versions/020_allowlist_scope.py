"""Keep existing IP allowlists from locking admins out of the dashboard.

Until now only agent and API keys were checked against the allowlist, whatever
scope an entry had. Dashboard access is checked from this release on, so entries
created earlier keep the effect they really had. Admins can opt in again from
the dashboard, which refuses a change that would lock them out.

Revision ID: 020_allowlist_scope
Revises: 019_restore_indexes
"""

from __future__ import annotations

from alembic import op

revision = "020_allowlist_scope"
down_revision = "019_restore_indexes"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("UPDATE ip_allowlist_entries SET is_enabled = false WHERE scope = 'dashboard'")
    op.execute("UPDATE ip_allowlist_entries SET scope = 'api' WHERE scope = 'all'")


def downgrade() -> None:
    """The original scopes are not recorded, so there is nothing to restore."""
