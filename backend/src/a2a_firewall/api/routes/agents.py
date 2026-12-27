from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from a2a_firewall.api.deps import get_current_agent, get_current_workspace
from a2a_firewall.core.audit_logger import add_audit_entry, changes
from a2a_firewall.core.security import generate_api_key
from a2a_firewall.core.workflow_quarantine import as_uuid
from a2a_firewall.db.database import get_db
from a2a_firewall.db.models import Agent, AgentPermission, Workspace

router = APIRouter()


async def _find_agent(agent_id: str, ws: Workspace, db: AsyncSession) -> Agent:
    try:
        wanted = uuid.UUID(agent_id)
    except ValueError:
        raise HTTPException(404, "Agent not found") from None
    result = await db.execute(select(Agent).where(Agent.id == wanted, Agent.workspace_id == ws.id))
    agent = result.scalar_one_or_none()
    if not agent:
        raise HTTPException(404, "Agent not found")
    return agent


Text = Annotated[str, Field(max_length=300)]
# Whether it only suggests, acts after a person agreed, or acts on its own
Autonomy = Literal["suggests", "asks_first", "acts_alone"]


class AgentCreate(BaseModel):
    name: str
    description: str | None = None
    capabilities: list[str] = []
    owner: Text | None = None
    purpose: Text | None = None
    autonomy: Autonomy | None = None


class AgentUpdate(BaseModel):
    description: str | None = None
    owner: Text | None = None
    purpose: Text | None = None
    autonomy: Autonomy | None = None


def _described(agent: Agent) -> dict[str, Any]:
    return {
        "description": agent.description,
        "owner": agent.owner,
        "purpose": agent.purpose,
        "autonomy": agent.autonomy,
    }


@router.post("")
async def register_agent(
    body: AgentCreate,
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    raw_key, key_hash = generate_api_key("agt")
    agent = Agent(
        workspace_id=ws.id,
        name=body.name,
        description=body.description,
        api_key_hash=key_hash,
        capabilities=body.capabilities,
        owner=body.owner,
        purpose=body.purpose,
        autonomy=body.autonomy,
    )
    db.add(agent)
    await db.flush()
    add_audit_entry(
        db,
        ws,
        "agent.created",
        "agent",
        agent.id,
        f"Registered agent '{agent.name}'",
        {"capabilities": agent.capabilities},
    )
    await db.commit()
    return {"agent_id": str(agent.id), "name": agent.name, "api_key": raw_key}


@router.get("/me")
async def get_my_agent(agent: Agent = Depends(get_current_agent)) -> dict[str, Any]:
    """Return the agent identified by the Bearer token (agent key)."""
    return {
        "id": str(agent.id),
        "workspace_id": str(agent.workspace_id),
        "name": agent.name,
        "description": agent.description,
        "status": agent.status,
        "capabilities": agent.capabilities,
    }


@router.get("/{agent_id}")
async def get_agent(
    agent_id: str,
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    agent = await _find_agent(agent_id, ws, db)
    return {
        "id": str(agent.id),
        "name": agent.name,
        **_described(agent),
        "status": agent.status,
        "capabilities": agent.capabilities,
    }


@router.patch("/{agent_id}")
async def update_agent(
    agent_id: str,
    body: AgentUpdate,
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Change what an agent is for and who answers for it. Fields that are not sent stay."""
    agent = await _find_agent(agent_id, ws, db)
    before = _described(agent)
    for field, value in body.model_dump(exclude_unset=True).items():
        setattr(agent, field, value or None)
    diff = changes(before, _described(agent))
    if diff:
        add_audit_entry(
            db,
            ws,
            "agent.updated",
            "agent",
            agent.id,
            f"Changed the {', '.join(diff['after'])} of agent '{agent.name}'",
            diff,
        )
    await db.commit()
    return {"id": str(agent.id), "name": agent.name, **_described(agent)}


class PermissionCreate(BaseModel):
    receiver_id: str
    task_type: str | None = None
    allowed: bool = True


def _permission(perm: AgentPermission) -> dict[str, Any]:
    return {
        "id": str(perm.id),
        "sender_id": str(perm.sender_id),
        "receiver_id": str(perm.receiver_id),
        "task_type": perm.task_type,
        "allowed": bool(perm.allowed),
    }


@router.get("/{agent_id}/permissions")
async def list_permissions(
    agent_id: str,
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    """List what `agent_id` may send to which agents, and what not."""
    sender = await _find_agent(agent_id, ws, db)
    found = await db.execute(
        select(AgentPermission, Agent.name)
        .join(Agent, Agent.id == AgentPermission.receiver_id)
        .where(AgentPermission.workspace_id == ws.id, AgentPermission.sender_id == sender.id)
        .order_by(Agent.name, AgentPermission.created_at)
    )
    return [{**_permission(perm), "receiver_name": name} for perm, name in found.tuples()]


@router.post("/{agent_id}/permissions")
async def create_permission(
    agent_id: str,
    body: PermissionCreate,
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Grant or deny permission for `agent_id` to send to `receiver_id`.

    This replaces an earlier decision about the same task type, or without one, about any.
    """
    sender = await _find_agent(agent_id, ws, db)
    receiver = await _find_agent(body.receiver_id, ws, db)
    await db.execute(
        delete(AgentPermission).where(
            AgentPermission.workspace_id == ws.id,
            AgentPermission.sender_id == sender.id,
            AgentPermission.receiver_id == receiver.id,
            AgentPermission.task_type == body.task_type
            if body.task_type
            else AgentPermission.task_type.is_(None),
        )
    )
    perm = AgentPermission(
        workspace_id=ws.id,
        sender_id=sender.id,
        receiver_id=receiver.id,
        task_type=body.task_type or None,
        allowed=body.allowed,
    )
    db.add(perm)
    await db.flush()
    add_audit_entry(
        db,
        ws,
        "agent.permission_added",
        "agent",
        sender.id,
        f"{'Allowed' if perm.allowed else 'Forbade'} '{sender.name}' to send "
        f"{perm.task_type or 'any'} tasks to '{receiver.name}'",
        {"receiver_id": body.receiver_id, "task_type": perm.task_type, "allowed": perm.allowed},
    )
    await db.commit()
    return _permission(perm)


@router.delete("/{agent_id}/permissions/{permission_id}")
async def delete_permission(
    agent_id: str,
    permission_id: str,
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> dict[str, str]:
    """Remove a permission. The workspace's default applies again."""
    sender = await _find_agent(agent_id, ws, db)
    perm = await db.scalar(
        select(AgentPermission).where(
            AgentPermission.id == as_uuid(permission_id),
            AgentPermission.workspace_id == ws.id,
            AgentPermission.sender_id == sender.id,
        )
    )
    if perm is None:
        raise HTTPException(404, "Permission not found")
    receiver = await db.get(Agent, perm.receiver_id)
    await db.delete(perm)
    add_audit_entry(
        db,
        ws,
        "agent.permission_removed",
        "agent",
        sender.id,
        f"Removed what was set for {perm.task_type or 'any'} tasks from '{sender.name}' to "
        f"'{receiver.name if receiver else perm.receiver_id}'",
        {
            "receiver_id": str(perm.receiver_id),
            "task_type": perm.task_type,
            "allowed": perm.allowed,
        },
    )
    await db.commit()
    return {"deleted": permission_id}


class StopAll(BaseModel):
    reason: Text = ""


@router.post("/stop-all")
async def stop_all_agents(
    body: StopAll,
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Refuse every message from now on, also in log-only mode, until someone resumes."""
    if ws.agents_stopped_at is None:
        ws.agents_stopped_at = datetime.now(UTC)
        add_audit_entry(
            db,
            ws,
            "agents.stopped",
            "workspace",
            ws.id,
            f"Stopped all agents{': ' + body.reason if body.reason else ''}",
        )
        await db.commit()
    return {"agents_stopped_at": ws.agents_stopped_at.isoformat()}


@router.post("/resume-all")
async def resume_all_agents(
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Undo stop-all. Agents that were suspended one by one stay suspended."""
    if ws.agents_stopped_at is not None:
        ws.agents_stopped_at = None
        add_audit_entry(db, ws, "agents.resumed", "workspace", ws.id, "Resumed all agents")
        await db.commit()
    return {"agents_stopped_at": None}


@router.post("/{agent_id}/suspend")
async def suspend_agent(
    agent_id: str,
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Mark an agent as suspended (cannot send/receive tasks)."""
    agent = await _find_agent(agent_id, ws, db)
    agent.status = "suspended"
    add_audit_entry(db, ws, "agent.suspended", "agent", agent.id, f"Suspended agent '{agent.name}'")
    await db.commit()
    return {"id": str(agent.id), "status": agent.status}


@router.post("/{agent_id}/reactivate")
async def reactivate_agent(
    agent_id: str,
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Mark a suspended agent as active."""
    agent = await _find_agent(agent_id, ws, db)
    agent.status = "active"
    add_audit_entry(
        db, ws, "agent.reactivated", "agent", agent.id, f"Reactivated agent '{agent.name}'"
    )
    await db.commit()
    return {"id": str(agent.id), "status": agent.status}


@router.post("/{agent_id}/rotate-key")
async def rotate_agent_key(
    agent_id: str,
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Rotate the API key for an agent. Old key becomes invalid immediately."""
    agent = await _find_agent(agent_id, ws, db)
    new_raw, new_hash = generate_api_key("agt")
    agent.api_key_hash = new_hash
    add_audit_entry(
        db, ws, "agent.key_replaced", "agent", agent.id, f"Replaced the key of agent '{agent.name}'"
    )
    await db.commit()
    return {"id": str(agent.id), "api_key": new_raw}


@router.get("")
async def list_agents(
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    result = await db.execute(select(Agent).where(Agent.workspace_id == ws.id))
    agents = result.scalars().all()
    return [
        {
            "id": str(a.id),
            "name": a.name,
            **_described(a),
            "status": a.status,
            "capabilities": a.capabilities,
        }
        for a in agents
    ]


# ---------------------------------------------------------------------------
# Agent Software Inventory (Security Expansion: CVE / CVSS)
# ---------------------------------------------------------------------------


class InventoryItem(BaseModel):
    component_name: str
    component_version: str
    cpe_string: str | None = None


class InventoryUpdate(BaseModel):
    components: list[InventoryItem]


@router.post("/{agent_id}/inventory")
async def update_inventory(
    agent_id: str,
    body: InventoryUpdate,
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Register/update an agent's software inventory."""
    from a2a_firewall.db.models import AgentSoftwareInventory

    agent = await _find_agent(agent_id, ws, db)

    # Delete existing inventory and replace
    existing = await db.execute(
        select(AgentSoftwareInventory).where(AgentSoftwareInventory.agent_id == agent.id)
    )
    for row in existing.scalars().all():
        await db.delete(row)

    # Insert new
    from datetime import datetime

    for item in body.components:
        db.add(
            AgentSoftwareInventory(
                agent_id=agent.id,
                component_name=item.component_name,
                component_version=item.component_version,
                cpe_string=item.cpe_string,
                last_scanned_at=datetime.now(UTC),
            )
        )

    add_audit_entry(
        db,
        ws,
        "agent.inventory_updated",
        "agent",
        agent.id,
        f"Updated the software list of agent '{agent.name}' ({len(body.components)} components)",
    )
    await db.commit()
    return {
        "agent_id": str(agent.id),
        "components_registered": len(body.components),
    }


@router.get("/{agent_id}/inventory")
async def get_inventory(
    agent_id: str,
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Get an agent's software inventory."""
    from a2a_firewall.db.models import AgentSoftwareInventory

    agent = await _find_agent(agent_id, ws, db)
    result = await db.execute(
        select(AgentSoftwareInventory).where(AgentSoftwareInventory.agent_id == agent.id)
    )
    components = result.scalars().all()
    return {
        "agent_id": agent_id,
        "components": [
            {
                "id": str(c.id),
                "component_name": str(c.component_name),
                "component_version": str(c.component_version),
                "cpe_string": c.cpe_string,
                "last_scanned_at": str(c.last_scanned_at) if c.last_scanned_at else None,
            }
            for c in components
        ],
    }


@router.get("/{agent_id}/vulnerabilities")
async def scan_agent_vulnerabilities(
    agent_id: str,
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Scan an agent's software inventory against CVE data."""
    from a2a_firewall.db.models import AgentSoftwareInventory
    from a2a_firewall.detection.cve_lookup import match_component

    agent = await _find_agent(agent_id, ws, db)
    result = await db.execute(
        select(AgentSoftwareInventory).where(AgentSoftwareInventory.agent_id == agent.id)
    )
    components = result.scalars().all()

    vulnerabilities: list[dict[str, Any]] = []
    for comp in components:
        try:
            matches = await match_component(
                component_name=str(comp.component_name),
                component_version=str(comp.component_version),
                cpe_string=str(comp.cpe_string) if comp.cpe_string else None,
            )
            for cve in matches:
                if cve.found:
                    vulnerabilities.append(
                        {
                            "component": str(comp.component_name),
                            "version": str(comp.component_version),
                            "cve_id": cve.cve_id,
                            "cvss_score": cve.cvss_score,
                            "severity": cve.severity,
                            "vector_string": cve.vector_string,
                            "description": cve.description[:200],
                            "published_date": cve.published_date,
                        }
                    )
        except Exception:
            continue

    return {
        "agent_id": agent_id,
        "components_scanned": len(components),
        "vulnerabilities_found": len(vulnerabilities),
        "vulnerabilities": vulnerabilities,
    }
