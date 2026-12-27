"""Agents that only demos and the simulation use.

Those send attacks, so they must never act as one of the workspace's real agents,
even if one of them happens to have the same name.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from a2a_firewall.core.audit_logger import add_audit_entry
from a2a_firewall.core.security import generate_api_key
from a2a_firewall.db.models import Agent, Workspace


async def get_demo_agents(
    db: AsyncSession, workspace: Workspace, roles: list[dict[str, Any]]
) -> dict[str, Agent]:
    """The demo agents for these roles, by name. Missing ones are created."""
    result = await db.execute(
        select(Agent)
        .where(Agent.workspace_id == workspace.id, Agent.metadata_["demo"].as_boolean())
        .order_by(Agent.created_at)
    )
    known = {agent.name: agent for agent in result.scalars()}
    created = []
    for role in roles:
        agent = known.get(role["name"])
        if agent is None:
            agent = Agent(
                workspace_id=workspace.id,
                api_key_hash=generate_api_key("agt")[1],
                status="active",
                metadata_={"demo": True},
                **role,
            )
            db.add(agent)
            known[agent.name] = agent
            created.append(agent.name)
        elif agent.status != "active":
            agent.status = "active"  # an earlier demo attack got it suspended
            add_audit_entry(
                db,
                workspace,
                "agent.reactivated",
                "agent",
                agent.id,
                f"Reactivated agent '{agent.name}' for a demo",
            )
    if created:
        add_audit_entry(
            db,
            workspace,
            "agent.created",
            "agent",
            description=f"Registered demo agents: {', '.join(created)}",
        )
    await db.flush()
    return {role["name"]: known[role["name"]] for role in roles}
