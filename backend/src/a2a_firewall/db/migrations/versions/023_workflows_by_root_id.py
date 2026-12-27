"""Track workflows by the root id their messages carry.

That id is chosen by the client. It does not have to be a stored task (the n8n
node makes its own), and two workspaces may use the same one. Such workflows were
never recorded, so they could not be quarantined either.

Revision ID: 023_workflows_by_root_id
Revises: 022_stable_workspace_key
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "023_workflows_by_root_id"
down_revision = "022_stable_workspace_key"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.drop_constraint(
        "workflow_instances_root_task_id_fkey", "workflow_instances", type_="foreignkey"
    )
    op.drop_constraint("uq_workflow_instances_root_task_id", "workflow_instances", type_="unique")
    op.create_unique_constraint(
        "uq_workflow_instances_workspace_root",
        "workflow_instances",
        ["workspace_id", "root_task_id"],
    )
    # Checked for every message, and almost always empty
    op.create_index(
        "ix_workflow_instances_quarantined",
        "workflow_instances",
        ["workspace_id"],
        postgresql_where=sa.text("quarantined"),
    )


def downgrade() -> None:
    op.drop_index("ix_workflow_instances_quarantined", table_name="workflow_instances")
    op.drop_constraint("uq_workflow_instances_workspace_root", "workflow_instances", type_="unique")
    # The old table could not hold these
    op.execute(
        "DELETE FROM workflow_instances w WHERE NOT EXISTS "
        "(SELECT 1 FROM tasks t WHERE t.id = w.root_task_id AND t.workspace_id = w.workspace_id)"
    )
    op.create_unique_constraint(
        "uq_workflow_instances_root_task_id", "workflow_instances", ["root_task_id"]
    )
    op.create_foreign_key(
        "workflow_instances_root_task_id_fkey",
        "workflow_instances",
        "tasks",
        ["root_task_id"],
        ["id"],
        ondelete="CASCADE",
    )
