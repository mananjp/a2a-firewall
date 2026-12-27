"""Workflow security routes — state, anomaly inspection, quarantine and release."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from a2a_firewall.api.deps import get_current_workspace
from a2a_firewall.core.audit_logger import add_audit_entry
from a2a_firewall.core.workflow_engine import WorkflowNode, compute_workflow_state
from a2a_firewall.core.workflow_quarantine import as_uuid, load_workflow
from a2a_firewall.db.database import get_db
from a2a_firewall.db.models import WorkflowInstance, Workspace

router = APIRouter()


class WorkflowStateResponse(BaseModel):
    state: dict[str, Any]
    nodes: list[dict[str, Any]]


class QuarantineResponse(BaseModel):
    root_task_id: str
    quarantined: bool
    message: str


async def _find_workflow(
    db: AsyncSession, workspace: Workspace, root_task_id: str
) -> tuple[uuid.UUID, list[WorkflowNode], WorkflowInstance | None]:
    """The tasks of a workflow and its record, which very old workflows do not have."""
    root = as_uuid(root_task_id)
    if root is None:
        raise HTTPException(status_code=400, detail="Invalid root_task_id")
    row = await db.scalar(
        select(WorkflowInstance).where(
            WorkflowInstance.workspace_id == workspace.id,
            WorkflowInstance.root_task_id == root,
        )
    )
    nodes = await load_workflow(db, workspace.id, root)
    if not nodes and row is None:
        raise HTTPException(status_code=404, detail="No tasks found for this workflow")
    return root, nodes, row


@router.get("")
async def list_workflows(
    limit: int = 50,
    workspace: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    """List workflow instances for the current workspace."""
    result = await db.execute(
        select(WorkflowInstance)
        .where(WorkflowInstance.workspace_id == workspace.id)
        .order_by(WorkflowInstance.updated_at.desc())
        .limit(limit)
    )
    return [
        {
            "id": str(r.id),
            "root_task_id": str(r.root_task_id),
            "node_count": r.node_count,
            "depth": r.depth,
            "cumulative_risk": r.cumulative_risk,
            "cumulative_exposure": r.cumulative_exposure,
            "distinct_agents": r.distinct_agents,
            "anomalies": r.anomalies,
            "quarantined": r.quarantined,
            "created_at": r.created_at.isoformat() if r.created_at else None,
            "updated_at": r.updated_at.isoformat() if r.updated_at else None,
        }
        for r in result.scalars().all()
    ]


@router.get("/{root_task_id}", response_model=WorkflowStateResponse)
async def get_workflow_state(
    root_task_id: str,
    workspace: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> WorkflowStateResponse:
    """Compute the current state and anomaly profile of a whole workflow graph."""
    root, nodes, row = await _find_workflow(db, workspace, root_task_id)
    state = compute_workflow_state(nodes, root_task_id=str(root))
    state.quarantined = bool(row and row.quarantined)
    return WorkflowStateResponse(state=state.to_dict(), nodes=[n.to_dict() for n in nodes])


@router.post("/{root_task_id}/quarantine", response_model=QuarantineResponse)
async def quarantine_workflow(
    root_task_id: str,
    workspace: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> QuarantineResponse:
    """Stop a workflow.

    Every further message in it is blocked, and its held messages cannot be approved,
    until someone releases it.
    """
    root, nodes, row = await _find_workflow(db, workspace, root_task_id)
    if row and row.quarantined:
        return QuarantineResponse(
            root_task_id=str(root), quarantined=True, message="Workflow was already quarantined."
        )
    if row is None:
        state = compute_workflow_state(nodes, root_task_id=str(root))
        row = WorkflowInstance(
            workspace_id=workspace.id,
            root_task_id=root,
            node_count=state.node_count,
            depth=state.depth,
            cumulative_risk=state.cumulative_risk,
            cumulative_exposure=state.cumulative_exposure,
            distinct_agents=state.distinct_agents,
            anomalies=[a.to_dict() for a in state.anomalies],
        )
        db.add(row)
    row.quarantined = True
    add_audit_entry(
        db,
        workspace,
        "workflow.quarantined",
        "workflow",
        root,
        f"Quarantined a workflow of {len(nodes)} tasks",
    )
    await db.commit()
    return QuarantineResponse(
        root_task_id=str(root),
        quarantined=True,
        message="Workflow quarantined. Its messages are blocked until you release it.",
    )


@router.post("/{root_task_id}/release", response_model=QuarantineResponse)
async def release_workflow(
    root_task_id: str,
    workspace: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> QuarantineResponse:
    """Let a quarantined workflow continue."""
    root, nodes, row = await _find_workflow(db, workspace, root_task_id)
    if row is None or not row.quarantined:
        return QuarantineResponse(
            root_task_id=str(root), quarantined=False, message="Workflow was not quarantined."
        )
    row.quarantined = False
    # What is known now was judged by whoever releases it; only something new counts again
    row.anomalies = [a.to_dict() for a in compute_workflow_state(nodes).anomalies]
    add_audit_entry(
        db,
        workspace,
        "workflow.released",
        "workflow",
        root,
        f"Released a workflow of {len(nodes)} tasks from quarantine",
    )
    await db.commit()
    return QuarantineResponse(
        root_task_id=str(root),
        quarantined=False,
        message="Workflow released. Its messages are inspected as usual again.",
    )
