from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from a2a_firewall.api.deps import get_current_workspace
from a2a_firewall.core.actor import get_actor
from a2a_firewall.core.audit_logger import add_audit_entry
from a2a_firewall.core.workflow_quarantine import find_quarantine
from a2a_firewall.db.database import get_db
from a2a_firewall.db.models import Agent, PolicyRule, ReviewItem, Task, Violation, Workspace

router = APIRouter()


@router.get("")
async def review_queue(
    status: Literal["pending", "decided"] = "pending",
    limit: int = Query(50, ge=1, le=200, description="Only applies to decided items"),
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    """List messages waiting for a person, or the latest ones already decided."""
    sender, receiver = aliased(Agent), aliased(Agent)
    query = (
        select(ReviewItem, Task, PolicyRule.name, sender.name, receiver.name)
        .join(Task, Task.id == ReviewItem.task_id)
        .outerjoin(PolicyRule, PolicyRule.id == Task.matched_rule_id)
        .outerjoin(sender, sender.id == Task.sender_id)
        .outerjoin(receiver, receiver.id == Task.receiver_id)
        .where(ReviewItem.workspace_id == ws.id)
    )
    if status == "pending":
        query = query.where(ReviewItem.status == "pending").order_by(ReviewItem.created_at)
    else:
        query = (
            query.where(ReviewItem.decided_at.is_not(None))
            .order_by(ReviewItem.decided_at.desc())
            .limit(limit)
        )
    rows = (await db.execute(query)).all()

    found = await db.execute(
        select(Violation).where(Violation.task_id.in_([task.id for _, task, *_ in rows]))
    )
    violations: dict[uuid.UUID, list[dict[str, str]]] = {}
    for v in found.scalars():
        violations.setdefault(v.task_id, []).append(
            {"type": v.violation_type, "severity": v.severity}
        )

    return [
        {
            "id": str(item.id),
            "status": item.status,
            "decided_by": item.decided_by,
            "decided_at": item.decided_at.isoformat() if item.decided_at else None,
            "reviewer_notes": item.reviewer_notes,
            "task_id": str(item.task_id),
            "trace_id": task.trace_id,
            "review_token": item.review_token,
            "review_callback_url": item.review_callback_url,
            "expires_at": str(item.expires_at),
            "sender": sender_name,
            "receiver": receiver_name,
            "task_type": task.task_type,
            "risk_score": task.risk_score,
            "payload": task.payload,
            # Why it was held: a policy asked for it, or a check found something
            "decision_reason": task.decision_reason,
            "policy": policy_name,
            "violations": violations.get(task.id, []),
        }
        for item, task, policy_name, sender_name, receiver_name in rows
    ]


class DecideBody(BaseModel):
    action: str
    notes: str | None = None


@router.post("/{review_token}/decide")
async def decide_review(
    review_token: str,
    body: DecideBody,
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    # Lock the row, so two reviewers cannot both decide it
    result = await db.execute(
        select(ReviewItem).where(ReviewItem.review_token == review_token).with_for_update()
    )
    item = result.scalar_one_or_none()
    if not item or str(item.workspace_id) != str(ws.id):
        raise HTTPException(404, "Review item not found")
    if item.status != "pending":
        raise HTTPException(409, f"Already {item.status}")
    if body.action == "approve":
        if ws.agents_stopped_at:
            raise HTTPException(409, "All agents are stopped. Resume them first.")
        task = await db.get(Task, item.task_id)
        if task and await find_quarantine(
            db, ws.id, root_task_id=task.root_task_id, task_ids=(task.id,)
        ):
            raise HTTPException(
                409, "This message belongs to a quarantined workflow. Release the workflow first."
            )
    item.status = "approved" if body.action == "approve" else "rejected"
    item.reviewer_notes = body.notes
    item.decided_at = datetime.now(UTC)
    item.decided_by = get_actor().name
    add_audit_entry(
        db,
        ws,
        f"review.{item.status}",
        "review",
        item.id,
        f"{item.status.capitalize()} the held message of task {item.task_id}",
        {"task_id": str(item.task_id), "notes": body.notes},
    )
    await db.commit()

    if item.review_callback_url:
        from a2a_firewall.core.network_security import outbound_transport, validate_callback_url

        is_valid, reason = validate_callback_url(item.review_callback_url)
        if not is_valid:
            import logging

            logging.getLogger(__name__).warning(
                "Skipping review callback dispatch to unsafe URL '%s' for task %s: %s",
                item.review_callback_url,
                item.task_id,
                reason,
            )
        else:
            try:
                import httpx

                async with httpx.AsyncClient(timeout=5.0, transport=outbound_transport()) as client:
                    await client.post(
                        item.review_callback_url,
                        json={
                            "decision": "approve" if body.action == "approve" else "reject",
                            "reason": body.notes,
                            "review_token": review_token,
                            "task_id": str(item.task_id),
                        },
                    )
            except Exception as exc:
                import logging

                logging.getLogger(__name__).warning(
                    "Review callback to %s failed: %s", item.review_callback_url, exc
                )

    return {
        "status": item.status,
        "decided_at": str(item.decided_at),
        "decided_by": item.decided_by,
    }


@router.get("/{review_token}/status")
async def review_status(review_token: str, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    result = await db.execute(select(ReviewItem).where(ReviewItem.review_token == review_token))
    item = result.scalar_one_or_none()
    if not item:
        raise HTTPException(404, "Review token not found")
    return {"status": item.status, "reviewer_notes": item.reviewer_notes}
