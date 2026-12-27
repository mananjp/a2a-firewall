from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import ColumnElement, select
from sqlalchemy.ext.asyncio import AsyncSession

from a2a_firewall.core.scope import (
    is_subset,
    parse_requested_limits,
    parse_requested_scope,
)
from a2a_firewall.db.models import AgentPermission, ResourcePermission


async def _is_allowed(db: AsyncSession, *conditions: ColumnElement[bool]) -> bool | None:
    """What the agent permissions with these conditions say, or None if there are none.

    A permission can be there twice. If one of them forbids the message, it is forbidden.
    """
    found = (await db.execute(select(AgentPermission.allowed).where(*conditions))).scalars().all()
    return all(found) if found else None


async def check_permissions(
    request_data: dict[str, Any],
    sender: Any,
    workspace: Any,
    db: AsyncSession,
    parent_caveats: list[str] | None = None,
) -> dict[str, Any]:
    """Layer 2: agent permission check with task-type + resource scoping.

    Resolution order:
    1. Non-amplification (if ``parent_caveats`` provided) — every capability
       the request asks for must be a subset of the parent's caveats. Any
       widening short-circuits to ``allowed=False`` with
       ``check="non_amplification_violation"``.
    2. Exact match (sender, receiver, task_type) → allowed/blocked.
    3. Wildcard match (sender, receiver, task_type=None) → allowed/blocked.
    4. Resource-level check (agent, resource_type, action) → allowed/blocked.
    5. No match → controlled by workspace.default_deny.
    """
    # 1. Non-amplification (delegation non-amplification principle)
    if parent_caveats is not None:
        requested = parse_requested_scope(request_data)
        requested |= parse_requested_limits(request_data, parent_caveats)
        if not is_subset(requested, parent_caveats):
            return {
                "allowed": False,
                "check": "non_amplification_violation",
                "requested": sorted(requested),
                "parent_caveats": list(parent_caveats),
            }

    receiver_id = uuid.UUID(request_data["receiver_agent_id"])
    task_type = request_data.get("task_type")

    between_these = (
        AgentPermission.workspace_id == workspace.id,
        AgentPermission.sender_id == sender.id,
        AgentPermission.receiver_id == receiver_id,
    )

    # Try exact task_type match first
    if task_type:
        allowed = await _is_allowed(db, *between_these, AgentPermission.task_type == task_type)
        if allowed is not None:
            return {"allowed": allowed, "check": f"task_type:{task_type}"}

    # Fall back to wildcard (task_type=None) match
    allowed = await _is_allowed(db, *between_these, AgentPermission.task_type.is_(None))
    if allowed is not None:
        return {"allowed": allowed, "check": "task_type:wildcard"}

    # Resource-level permission check
    resource_type = request_data.get("resource_type")
    action = request_data.get("action")
    if resource_type and action:
        result = await db.execute(
            select(ResourcePermission).where(
                ResourcePermission.workspace_id == workspace.id,
                ResourcePermission.agent_id == sender.id,
                ResourcePermission.resource_type == resource_type,
                ResourcePermission.action == action,
            )
        )
        rp = result.scalar_one_or_none()
        if rp:
            return {"allowed": rp.allowed, "check": f"resource:{resource_type}:{action}"}

    return {"allowed": not workspace.default_deny, "check": "default_deny"}
