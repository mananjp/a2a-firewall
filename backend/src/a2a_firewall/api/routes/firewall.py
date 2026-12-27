from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from a2a_firewall.api.deps import get_current_agent
from a2a_firewall.core.workflow_quarantine import as_uuid
from a2a_firewall.db.database import get_db
from a2a_firewall.db.models import Agent, Task, Workspace
from a2a_firewall.detection.orchestrator import refuse_unknown_receiver, run_inspection

router = APIRouter()


class InspectRequest(BaseModel):
    # Send your own to make a repeated request safe: it gets the same answer again
    task_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    parent_task_id: str | None = None
    root_task_id: str | None = None
    receiver_agent_id: str  # id or name of an agent in the workspace
    task_type: str
    schema_version: str = "v1"
    payload: dict[str, Any]
    resource_type: str | None = None  # e.g. "account", "payment", "customer_data"
    resource_id: str | None = None  # e.g. "ACC-42", "TX-100"
    action: str | None = None  # e.g. "read", "transfer", "delete", "approve"
    declared_intent: str | None = None  # root task's purpose statement for intent-binding
    delegation_token: str | None = None  # macaroon-style parent token for non-amplification
    trace_id: str | None = None
    parent_span_id: str | None = None
    sdk_version: str | None = None
    depth: int = 0
    review_callback_url: str | None = None
    metadata: dict[str, Any] | None = None
    nonce: str | None = None
    timestamp: float | int | str | None = None
    # Ed25519 proof of sender identity, verified against the registered key.
    sender_signature: str | None = None
    message_hash: str | None = None

    @field_validator("task_id", "parent_task_id", "root_task_id")
    @classmethod
    def validate_task_ids(cls, v: str | None) -> str | None:
        if v and as_uuid(v) is None:
            raise ValueError("must be a UUID")
        return v

    @field_validator("review_callback_url")
    @classmethod
    def validate_review_callback_url(cls, v: str | None) -> str | None:
        if v:
            from a2a_firewall.core.network_security import validate_callback_url

            is_valid, reason = validate_callback_url(v)
            if not is_valid:
                raise ValueError(f"Invalid review_callback_url: {reason}")
        return v

    @field_validator("metadata")
    @classmethod
    def validate_metadata(cls, v: dict[str, Any] | None) -> dict[str, Any] | None:
        if isinstance(v, dict) and "review_callback_url" in v and v["review_callback_url"]:
            from a2a_firewall.core.network_security import validate_callback_url

            is_valid, reason = validate_callback_url(str(v["review_callback_url"]))
            if not is_valid:
                raise ValueError(f"Invalid metadata.review_callback_url: {reason}")
        return v


class InspectResponseRequest(BaseModel):
    """A response body / tool result to inspect before it reaches the agent."""

    response_body: Any
    context: str | None = None  # e.g. "llm_response" | "tool_result" | "rag_chunk"
    redact_pii: bool = True


async def _find_receiver(
    db: AsyncSession, workspace_id: uuid.UUID, receiver: str
) -> tuple[str | None, str]:
    """The id of the agent a message is for, which may be given by name, or what is wrong."""
    by_id = as_uuid(receiver)
    found = await db.scalars(
        select(Agent.id)
        .where(
            Agent.workspace_id == workspace_id,
            Agent.id == by_id if by_id else Agent.name == receiver,
        )
        .limit(2)
    )
    match [str(agent_id) for agent_id in found]:
        case [agent_id]:
            return agent_id, ""
        case []:
            return None, "Not an agent of this workspace. Use an id or a name from the Agents page."
        case _:
            return None, "Several agents have this name. Use the agent's id."


async def _has_known_parent(
    db: AsyncSession, workspace_id: uuid.UUID, body: InspectRequest
) -> bool:
    parent = as_uuid(body.parent_task_id)
    if parent == as_uuid(body.task_id):
        return True  # a task that is its own parent: the workflow engine has to see that
    known = select(Task.id).where(Task.id == parent, Task.workspace_id == workspace_id)
    return await db.scalar(known) is not None


@router.post("/inspect")
async def inspect(
    body: InspectRequest,
    agent: Agent = Depends(get_current_agent),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    ws_result = await db.execute(select(Workspace).where(Workspace.id == agent.workspace_id))
    workspace = ws_result.scalar_one()
    request = body.model_dump()
    receiver_id, problem = await _find_receiver(db, workspace.id, body.receiver_agent_id)
    if receiver_id is None:
        return await refuse_unknown_receiver(request, problem, agent, workspace, db)
    # The sender signed the receiver as written, so keep that next to the id
    request["_signed_receiver"] = body.receiver_agent_id
    request["receiver_agent_id"] = receiver_id
    # A parent this workspace never sent, or that was cleaned up, cannot be linked. The
    # message itself is still inspected like any other.
    if body.parent_task_id and not await _has_known_parent(db, workspace.id, body):
        request["parent_task_id"] = None
    return await run_inspection(request, agent, workspace, db)


@router.post("/inspect-response")
async def inspect_response(
    body: InspectResponseRequest,
    agent: Agent = Depends(get_current_agent),
) -> dict[str, Any]:
    """Inspect a response body / tool result before it reaches the agent.

    Catches PII leaks, prompt injections, destructive instructions and IPS
    signatures in upstream LLM responses and MCP tool results — the direction
    the proxy historically did not inspect.
    """
    from a2a_firewall.proxy.response_scanner import scan_response_body

    decision = scan_response_body(
        body.response_body,
        redact_pii=body.redact_pii,
    )
    return {
        "agent_id": str(agent.id),
        "context": body.context,
        "decision": decision["decision"],
        "allowed_to_proceed": decision["decision"] == "allow",
        "findings": decision["findings"],
        "redacted_body": decision["redacted_body"],
    }
