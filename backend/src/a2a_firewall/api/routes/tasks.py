from __future__ import annotations

import uuid
from collections.abc import Iterable
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from a2a_firewall.api.deps import get_current_workspace
from a2a_firewall.db.database import get_db
from a2a_firewall.db.models import ReviewItem, Task, TraceEvent, Violation, Workspace

router = APIRouter()

# In the order they run. The last ones before the LLM only leave a record if they found something.
_CHECKS = (
    "rate_limit",
    "identity",
    "preflight",
    "schema",
    "permissions",
    "rules",
    "ips_signatures",
    "pii_scan",
    "cve_risk",
    "groq",
)


def _found(check: str, attributes: dict[str, Any]) -> bool:
    if check in ("rate_limit", "permissions"):
        return not attributes.get("allowed", True)
    if check == "preflight":
        return bool(attributes.get("blocked"))
    if check == "groq":
        return bool(attributes.get("injection_detected") or attributes.get("hallucination_count"))
    if check in ("identity", "schema", "rules"):
        return bool(attributes.get("violations_count")) or attributes.get(
            "matched_rule_action"
        ) in ("block", "review")
    return True


def _steps(events: Iterable[TraceEvent]) -> list[dict[str, Any]]:
    """What each check of a message found, as recorded. A check that is missing did not run."""
    recorded = {e.event_name.removeprefix("firewall."): e for e in events}
    return [
        {
            "check": check,
            "duration_ms": event.duration_ms,
            "found": _found(check, event.attributes or {}),
            # The model's own words can quote the message; they are on the trace page
            "attributes": {
                k: v for k, v in (event.attributes or {}).items() if k != "rationale_excerpt"
            },
        }
        for check in _CHECKS
        if (event := recorded.get(check))
    ]


@router.get("")
async def list_recent_tasks(
    limit: int = 20,
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    """Return the most recent tasks for this workspace (live feed)."""
    result = await db.execute(
        select(Task).where(Task.workspace_id == ws.id).order_by(Task.created_at.desc()).limit(limit)
    )
    tasks = result.scalars().all()
    task_ids = [t.id for t in tasks]

    violations_by_task: dict[uuid.UUID, list[Violation]] = {}
    if task_ids:
        v_result = await db.execute(select(Violation).where(Violation.task_id.in_(task_ids)))
        for v in v_result.scalars().all():
            violations_by_task.setdefault(v.task_id, []).append(v)

    events_by_task: dict[uuid.UUID, list[TraceEvent]] = {}
    if task_ids:
        e_result = await db.execute(select(TraceEvent).where(TraceEvent.task_id.in_(task_ids)))
        for e in e_result.scalars().all():
            if e.task_id:
                events_by_task.setdefault(e.task_id, []).append(e)

    return [
        {
            "id": str(t.id),
            "task_type": t.task_type,
            "decision": t.decision,
            "would_decide": t.would_decide,
            "risk_score": t.risk_score,
            "decision_reason": t.decision_reason,
            "total_latency_ms": t.total_latency_ms,
            "groq_called": t.groq_called,
            "groq_injection_detected": t.groq_injection_detected,
            "depth": t.depth,
            "trace_id": t.trace_id,
            "created_at": str(t.created_at),
            "steps": _steps(events_by_task.get(t.id, [])),
            "violations": [
                {
                    "layer": v.layer,
                    "type": v.violation_type,
                    "violation_type": v.violation_type,
                    "severity": v.severity,
                    "details": v.details,
                }
                for v in violations_by_task.get(t.id, [])
            ],
        }
        for t in tasks
    ]


@router.get("/by-trace/{trace_id}")
async def trace_events(
    trace_id: str,
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    """Return all trace_events for a given trace_id, scoped to current workspace.

    Each event carries event_name, span_id, parent_span_id, attributes, duration_ms.
    Ordered by created_at so the dashboard can render a timeline.
    """
    result = await db.execute(
        select(TraceEvent)
        .where(TraceEvent.workspace_id == ws.id, TraceEvent.trace_id == trace_id)
        .order_by(TraceEvent.created_at)
    )
    events = result.scalars().all()
    return [
        {
            "id": str(e.id),
            "event_name": e.event_name,
            "span_id": e.span_id,
            "parent_span_id": e.parent_span_id,
            "duration_ms": e.duration_ms,
            "task_id": str(e.task_id) if e.task_id else None,
            "attributes": e.attributes,
            "created_at": str(e.created_at),
        }
        for e in events
    ]


@router.get("/{task_id}")
async def get_task(
    task_id: uuid.UUID,
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    result = await db.execute(select(Task).where(Task.id == task_id, Task.workspace_id == ws.id))
    task = result.scalar_one_or_none()
    if not task:
        raise HTTPException(404, "Task not found")
    viols = await db.execute(select(Violation).where(Violation.task_id == task.id))
    violations = viols.scalars().all()
    held = await db.execute(select(ReviewItem).where(ReviewItem.task_id == task.id))
    review = held.scalar_one_or_none()
    events = await db.scalars(select(TraceEvent).where(TraceEvent.task_id == task.id))
    return {
        "id": str(task.id),
        "decision": task.decision,
        "would_decide": task.would_decide,
        "decision_reason": task.decision_reason,
        "total_latency_ms": task.total_latency_ms,
        "steps": _steps(events),
        "risk_score": task.risk_score,
        "groq_rationale": task.groq_rationale,
        "groq_injection_detected": task.groq_injection_detected,
        "groq_hallucination_flags": task.groq_hallucination_flags,
        "depth": task.depth,
        "task_type": task.task_type,
        "trace_id": task.trace_id,
        "span_id": task.span_id,
        "review": {
            "status": review.status,
            "decided_by": review.decided_by,
            "decided_at": review.decided_at.isoformat() if review.decided_at else None,
            "notes": review.reviewer_notes,
        }
        if review
        else None,
        "violations": [
            {
                "layer": v.layer,
                "type": v.violation_type,
                "severity": v.severity,
                "details": v.details,
            }
            for v in violations
        ],
    }


@router.get("/{task_id}/lineage")
async def task_lineage(
    task_id: uuid.UUID,
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    """Return the lineage (ancestor chain) for a task, scoped to the current workspace.

    Returns 404 if the task does not belong to this workspace — prevents
    cross-tenant lineage leakage.
    """
    # Tenant isolation: confirm the task belongs to this workspace before
    # walking the lineage. The CTE itself also filters by workspace_id.
    task_check = await db.execute(
        select(Task.id).where(Task.id == task_id, Task.workspace_id == ws.id)
    )
    if task_check.scalar_one_or_none() is None:
        raise HTTPException(404, "Task not found")

    lineage_sql = """
        WITH RECURSIVE lineage AS (
            SELECT id, parent_task_id, sender_id, receiver_id, task_type, decision, depth
            FROM tasks WHERE id = :task_id AND workspace_id = :ws_id
            UNION ALL
            SELECT t.id, t.parent_task_id, t.sender_id, t.receiver_id, t.task_type, t.decision, t.depth
            FROM tasks t JOIN lineage l ON t.id = l.parent_task_id
            WHERE t.workspace_id = :ws_id
        )
        SELECT * FROM lineage ORDER BY depth
    """
    result = await db.execute(text(lineage_sql), {"task_id": task_id, "ws_id": str(ws.id)})
    rows = result.fetchall()
    return [dict(r._mapping) for r in rows]
