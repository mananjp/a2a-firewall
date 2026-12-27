"""Remove the copy of every message that telemetry kept and nothing ever read.

The clean-up blanks a message after the period that the workspace chose, but this copy
stayed for as long as the telemetry did.

Revision ID: 026_no_message_copies
Revises: 025_mark_demo_agents
"""

from __future__ import annotations

from alembic import op

revision = "026_no_message_copies"
down_revision = "025_mark_demo_agents"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "UPDATE telemetry_events SET payload_snapshot = NULL WHERE payload_snapshot IS NOT NULL"
    )


def downgrade() -> None:
    """The copies are gone for good. The messages themselves are still there."""
