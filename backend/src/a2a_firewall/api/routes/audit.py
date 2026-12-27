"""Audit API routes — delegation chain reconstruction and compliance exports."""

from __future__ import annotations

import csv
import io
import json
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy import ColumnElement, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from a2a_firewall.api.deps import get_current_workspace
from a2a_firewall.db.database import get_db
from a2a_firewall.db.models import Agent, AuditLog, DelegationChain, Task, Workspace

router = APIRouter()


@router.get("/tasks/{task_id}/delegation-chain")
async def get_task_delegation_chain(
    task_id: str,
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Reconstruct the full delegation chain for a task (ordered hop list).

    Returns 404 if the task is not found in the authenticated workspace.
    """
    try:
        task_uuid = uuid.UUID(task_id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail="Invalid task_id UUID format") from e

    # Verify task belongs to workspace
    task_res = await db.execute(
        select(Task).where(Task.id == task_uuid, Task.workspace_id == ws.id)
    )
    task = task_res.scalar_one_or_none()
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")

    # Retrieve all delegation chain entries for this root task lineage
    query = (
        select(DelegationChain, Agent)
        .outerjoin(Agent, DelegationChain.sender_agent_id == Agent.id)
        .join(Task, DelegationChain.task_id == Task.id)
        .where(
            DelegationChain.workspace_id == ws.id,
            Task.root_task_id == task.root_task_id,
        )
        .order_by(DelegationChain.delegation_depth)
    )
    res = await db.execute(query)
    rows = res.all()

    # Pre-fetch agent names map for receiver names
    agent_ids = set()
    for dc, _ in rows:
        agent_ids.add(dc.sender_agent_id)
        agent_ids.add(dc.receiver_agent_id)

    agents_map: dict[uuid.UUID, str] = {}
    if agent_ids:
        agents_res = await db.execute(select(Agent).where(Agent.id.in_(agent_ids)))
        for ag in agents_res.scalars().all():
            agents_map[ag.id] = ag.name

    hops = []
    for dc, sender_agent in rows:
        hops.append(
            {
                "id": str(dc.id),
                "task_id": str(dc.task_id),
                "sender_id": str(dc.sender_agent_id),
                "sender_name": sender_agent.name if sender_agent else "Unknown",
                "receiver_id": str(dc.receiver_agent_id),
                "receiver_name": agents_map.get(dc.receiver_agent_id, "Unknown"),
                "delegation_depth": dc.delegation_depth,
                "caveats": dc.caveats,
                "signature_valid": dc.signature_valid,
                "chain_hash": dc.chain_hash,
                "created_at": dc.created_at.isoformat() if dc.created_at else None,
            }
        )

    return {
        "task_id": str(task.id),
        "root_task_id": str(task.root_task_id),
        "declared_intent": task.declared_intent,
        "intent_drift_score": task.intent_drift_score,
        "hops_count": len(hops),
        "hops": hops,
    }


@router.get("/delegation-chains")
async def export_delegation_chains(
    since: str | None = Query(None, description="ISO timestamp filter (e.g. 2026-01-01T00:00:00)"),
    limit: int = Query(100, ge=1, le=1000),
    format: str = Query("json", description="Export format: json or csv"),
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> Any:
    """Export delegation chain events for compliance auditing (JSON or CSV)."""
    stmt = (
        select(DelegationChain, Agent)
        .outerjoin(Agent, DelegationChain.sender_agent_id == Agent.id)
        .where(DelegationChain.workspace_id == ws.id)
        .order_by(DelegationChain.created_at.desc())
        .limit(limit)
    )

    if since:
        try:
            since_dt = datetime.fromisoformat(since)
            stmt = stmt.where(DelegationChain.created_at >= since_dt)
        except ValueError as e:
            raise HTTPException(status_code=400, detail="Invalid ISO timestamp for 'since'") from e

    res = await db.execute(stmt)
    rows = res.all()

    # Pre-fetch agent names map for receiver names
    agent_ids = set()
    for dc, _ in rows:
        agent_ids.add(dc.sender_agent_id)
        agent_ids.add(dc.receiver_agent_id)

    agents_map: dict[uuid.UUID, str] = {}
    if agent_ids:
        agents_res = await db.execute(select(Agent).where(Agent.id.in_(agent_ids)))
        for ag in agents_res.scalars().all():
            agents_map[ag.id] = ag.name

    events = []
    for dc, sender_agent in rows:
        events.append(
            {
                "timestamp": dc.created_at.isoformat() if dc.created_at else "",
                "task_id": str(dc.task_id),
                "sender_id": str(dc.sender_agent_id),
                "sender_name": sender_agent.name if sender_agent else "Unknown",
                "receiver_id": str(dc.receiver_agent_id),
                "receiver_name": agents_map.get(dc.receiver_agent_id, "Unknown"),
                "delegation_depth": dc.delegation_depth,
                "caveats": ",".join(dc.caveats)
                if isinstance(dc.caveats, list)
                else str(dc.caveats),
                "signature_valid": dc.signature_valid,
                "chain_hash": dc.chain_hash,
            }
        )

    if format.lower() == "csv":
        return _csv_response(
            f"delegation_audit_{ws.id}.csv",
            [
                "timestamp",
                "task_id",
                "sender_id",
                "sender_name",
                "receiver_id",
                "receiver_name",
                "delegation_depth",
                "caveats",
                "signature_valid",
                "chain_hash",
            ],
            events,
        )

    return {
        "workspace_id": str(ws.id),
        "count": len(events),
        "events": events,
    }


# ---------------------------------------------------------------------------
# Enterprise System Audit Trail
# ---------------------------------------------------------------------------


class LogFilters:
    """The filters shared by the audit log and its export."""

    def __init__(
        self,
        actor_email: str | None = Query(None, description="Part of a person's or key's name"),
        action: str | None = Query(None, description="An exact action, such as agent.suspended"),
        category: str | None = Query(None, description="All actions of a kind, such as agent"),
        entity_type: str | None = Query(None),
        from_date: datetime | None = Query(None, alias="from", description="UTC if no offset"),
        to_date: datetime | None = Query(None, alias="to", description="UTC if no offset"),
        search: str | None = Query(None),
    ) -> None:
        def utc(value: datetime) -> datetime:
            return value if value.tzinfo else value.replace(tzinfo=UTC)

        self.conditions: list[ColumnElement[bool]] = []
        if actor_email:
            self.conditions.append(AuditLog.actor_email.icontains(actor_email, autoescape=True))
        if action:
            self.conditions.append(AuditLog.action == action)
        if category:
            self.conditions.append(AuditLog.action.startswith(f"{category}.", autoescape=True))
        if entity_type:
            self.conditions.append(AuditLog.entity_type == entity_type)
        if from_date:
            self.conditions.append(AuditLog.created_at >= utc(from_date))
        if to_date:
            self.conditions.append(AuditLog.created_at <= utc(to_date))
        if search:
            self.conditions.append(
                or_(
                    AuditLog.description.icontains(search, autoescape=True),
                    AuditLog.action.icontains(search, autoescape=True),
                    AuditLog.actor_email.icontains(search, autoescape=True),
                )
            )

    async def fetch(
        self, db: AsyncSession, ws: Workspace, limit: int, offset: int = 0
    ) -> tuple[int, Sequence[AuditLog]]:
        """How many entries match, and one page of them, newest first."""
        where = (AuditLog.workspace_id == ws.id, *self.conditions)
        total = await db.scalar(select(func.count()).select_from(AuditLog).where(*where))
        page = await db.execute(
            select(AuditLog)
            .where(*where)
            .order_by(AuditLog.created_at.desc(), AuditLog.id)
            .limit(limit)
            .offset(offset)
        )
        return total or 0, page.scalars().all()


@router.get("/logs")
async def list_enterprise_audit_logs(
    filters: LogFilters = Depends(),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Search the audit log: who changed what, when and from where."""
    total, logs = await filters.fetch(db, ws, limit, offset)
    items = [
        {
            "id": str(log.id),
            "actor_id": log.actor_id,
            "actor_email": log.actor_email,
            "actor_type": log.actor_type,
            "action": log.action,
            "entity_type": log.entity_type,
            "entity_id": log.entity_id,
            "description": log.description,
            "diff": log.diff,
            "ip_address": log.ip_address,
            "status": log.status,
            "created_at": log.created_at.isoformat() if log.created_at else None,
        }
        for log in logs
    ]
    return {
        "workspace_id": str(ws.id),
        "total": total,
        "count": len(items),
        "logs": items,
    }


@router.get("/logs/export")
async def export_enterprise_audit_logs(
    filters: LogFilters = Depends(),
    format: str = Query("json", description="json or csv"),
    limit: int = Query(10_000, ge=1, le=50_000),
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> Any:
    """Export the audit log for an auditor or a SIEM, newest entries first.

    `total` (in CSV: the X-Total-Count header) says how many entries match. If
    that is more than were exported, choose a shorter period or a higher limit.
    """
    total, logs = await filters.fetch(db, ws, limit)
    items = [
        {
            "timestamp": log.created_at.isoformat() if log.created_at else "",
            "actor": log.actor_email,
            "actor_type": log.actor_type,
            "action": log.action,
            "entity_type": log.entity_type,
            "entity_id": log.entity_id or "",
            "description": log.description or "",
            "changes": log.diff or {},
            "ip_address": log.ip_address or "",
            "status": log.status,
        }
        for log in logs
    ]
    if format.lower() == "csv":
        columns = [
            "timestamp",
            "actor",
            "actor_type",
            "action",
            "entity_type",
            "entity_id",
            "description",
            "changes",
            "ip_address",
            "status",
        ]
        response = _csv_response(f"enterprise_audit_{ws.id}.csv", columns, items)
        response.headers["X-Total-Count"] = str(total)
        return response
    return {
        "workspace_id": str(ws.id),
        "total": total,
        "exported_count": len(items),
        "logs": items,
    }


def _csv_response(filename: str, columns: list[str], rows: list[dict[str, Any]]) -> Response:
    def cell(value: Any) -> Any:
        if isinstance(value, dict):
            value = json.dumps(value) if value else ""
        # A spreadsheet runs text like "=1+1" as a formula. A quote in front stops that.
        if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
            return f"'{value}"
        return value

    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=columns)
    writer.writeheader()
    writer.writerows({name: cell(row[name]) for name in columns} for row in rows)
    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )
