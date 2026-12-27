"""Stopping a whole workflow.

While a workflow is quarantined, every message in it is refused until someone
releases it. The sender says which workflow a message belongs to, so the tasks it
descends from are checked too: a "new" workflow cannot be started from inside a
quarantined one. A message that names neither cannot be linked to it; suspend the
agent to stop everything it sends.
"""

from __future__ import annotations

import uuid

from sqlalchemy import literal, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from a2a_firewall.core.workflow_engine import WorkflowNode, node_from_task
from a2a_firewall.db.models import Task, WorkflowInstance

# Far above any real chain; also ends the walk if a task names itself as parent
MAX_ANCESTORS = 100

# Everything but the payload, which can be large and is not needed here
_NODE_COLUMNS = (
    Task.id,
    Task.parent_task_id,
    Task.sender_id,
    Task.receiver_id,
    Task.depth,
    Task.risk_score,
    Task.decision,
    Task.decision_reason,
    Task.resource_type,
    Task.action,
    Task.task_type,
)


def as_uuid(value: str | uuid.UUID | None) -> uuid.UUID | None:
    """The id, or None when it is missing or not an id at all."""
    try:
        return uuid.UUID(str(value)) if value else None
    except ValueError:
        return None


async def load_workflow(
    db: AsyncSession, workspace_id: uuid.UUID, root_task_id: uuid.UUID
) -> list[WorkflowNode]:
    """All tasks of a workflow, oldest first."""
    rows = await db.execute(
        select(*_NODE_COLUMNS)
        .where(Task.workspace_id == workspace_id, Task.root_task_id == root_task_id)
        .order_by(Task.created_at)
    )
    return [node_from_task(row) for row in rows]


async def find_quarantine(
    db: AsyncSession,
    workspace_id: uuid.UUID,
    *,
    root_task_id: uuid.UUID | None,
    task_ids: tuple[uuid.UUID | None, ...] = (),
) -> uuid.UUID | None:
    """The quarantined workflow that a message belongs to, if any.

    ``task_ids`` are the message itself and its parent. Known tasks among them and
    everything they descend from are looked up, whatever root the message names.
    """
    belongs = [WorkflowInstance.root_task_id == root_task_id]
    known = [task_id for task_id in task_ids if task_id]
    if known:
        ancestors = (
            select(Task.parent_task_id, Task.root_task_id, literal(1).label("hop"))
            .where(Task.workspace_id == workspace_id, Task.id.in_(known))
            .cte("ancestors", recursive=True)
        )
        ancestors = ancestors.union_all(
            select(Task.parent_task_id, Task.root_task_id, ancestors.c.hop + 1)
            .join(ancestors, Task.id == ancestors.c.parent_task_id)
            .where(Task.workspace_id == workspace_id, ancestors.c.hop < MAX_ANCESTORS)
        )
        belongs.append(WorkflowInstance.root_task_id.in_(select(ancestors.c.root_task_id)))
    found = await db.execute(
        select(WorkflowInstance.root_task_id)
        .where(
            WorkflowInstance.workspace_id == workspace_id,
            WorkflowInstance.quarantined,
            or_(*belongs),
        )
        .limit(1)
    )
    return found.scalar_one_or_none()
