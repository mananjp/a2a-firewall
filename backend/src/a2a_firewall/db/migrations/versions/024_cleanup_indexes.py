"""Indexes for the retention clean-up, and for the alert and review lists.

Removing a task makes the database look for everything that refers to it. Without
an index that is one full table scan per task.

Revision ID: 024_cleanup_indexes
Revises: 023_workflows_by_root_id
"""

from __future__ import annotations

from alembic import op

revision = "024_cleanup_indexes"
down_revision = "023_workflows_by_root_id"
branch_labels = None
depends_on = None

_INDEXES = (
    ("ix_trace_events_task_id", "trace_events", ["task_id"]),
    ("ix_soc_alerts_task_id", "soc_alerts", ["task_id"]),
    ("ix_soc_alerts_source_violation_id", "soc_alerts", ["source_violation_id"]),
    ("ix_soc_alerts_workspace_created", "soc_alerts", ["workspace_id", "created_at"]),
    ("ix_review_items_workspace_status", "review_items", ["workspace_id", "status"]),
)


def upgrade() -> None:
    for name, table, columns in _INDEXES:
        op.create_index(name, table, columns)


def downgrade() -> None:
    for name, table, _ in reversed(_INDEXES):
        op.drop_index(name, table_name=table)
