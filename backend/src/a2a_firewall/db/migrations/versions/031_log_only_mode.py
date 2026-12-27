"""Log-only mode, a control that stops all agents, and who answers for an agent.

Revision ID: 031_log_only_mode
Revises: 030_compliance_rules
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "031_log_only_mode"
down_revision = "030_compliance_rules"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "workspaces",
        sa.Column("enforcement", sa.String(), server_default="enforce", nullable=False),
    )
    op.add_column(
        "workspaces", sa.Column("agents_stopped_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column("tasks", sa.Column("would_decide", sa.String(), nullable=True))
    for column in ("owner", "purpose", "autonomy"):
        op.add_column("agents", sa.Column(column, sa.String(), nullable=True))


def downgrade() -> None:
    for column in ("owner", "purpose", "autonomy"):
        op.drop_column("agents", column)
    op.drop_column("tasks", "would_decide")
    op.drop_column("workspaces", "agents_stopped_at")
    op.drop_column("workspaces", "enforcement")
