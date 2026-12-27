from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from a2a_firewall.api.deps import get_current_workspace
from a2a_firewall.core.actor import Actor, get_actor
from a2a_firewall.core.audit_logger import add_audit_entry, changes
from a2a_firewall.core.rbac_manager import expand
from a2a_firewall.core.security import generate_api_key, replace_workspace_key
from a2a_firewall.db.database import get_db
from a2a_firewall.db.models import Account, Workspace

router = APIRouter()


class WorkspaceCreate(BaseModel):
    name: str
    admin_email: str


@router.post("/register")
async def register_workspace(
    body: WorkspaceCreate, db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    """Create a workspace whose only credential is its key (for scripts and SDKs).

    It has no password, so email login stays closed until the owner sets one.
    """
    email = body.admin_email.strip().lower()
    for column in (Workspace.admin_email, Account.email):
        taken = await db.execute(select(column).where(func.lower(column) == email).limit(1))
        if taken.scalar_one_or_none():
            raise HTTPException(status_code=409, detail="Email already registered")
    raw_key, key_hash = generate_api_key("ws")
    ws = Workspace(name=body.name, admin_email=email, api_key_hash=key_hash)
    db.add(ws)
    await db.flush()
    add_audit_entry(
        db,
        ws,
        "workspace.created",
        "workspace",
        ws.id,
        f"Created the workspace '{ws.name}'",
        actor=Actor(email, "user"),
    )
    await db.commit()
    await db.refresh(ws)
    return {"workspace_id": str(ws.id), "api_key": raw_key, "name": ws.name}


@router.get("/me")
async def get_my_workspace(
    ws: Workspace = Depends(get_current_workspace),
) -> dict[str, Any]:
    """Return the current workspace, and what the caller may do in it."""
    actor = get_actor()
    return {
        "access": {
            "name": actor.name,
            "kind": actor.kind,
            "role": actor.role,
            "permissions": sorted(expand(actor.permissions)),
        },
        "id": str(ws.id),
        "name": ws.name,
        "admin_email": ws.admin_email,
        **workspace_settings(ws),
        "agents_stopped_at": ws.agents_stopped_at.isoformat() if ws.agents_stopped_at else None,
        "created_at": str(ws.created_at),
        "api_key_created_at": ws.api_key_created_at.isoformat() if ws.api_key_created_at else None,
    }


@router.post("/me/rotate-key")
async def rotate_workspace_key(
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Replace the workspace key. The old one stops working at once.

    Nothing else changes this key: it survives signing in and password changes.
    """
    raw_key = replace_workspace_key(ws)
    add_audit_entry(
        db, ws, "workspace.key_replaced", "workspace", ws.id, "Replaced the workspace key"
    )
    await db.commit()
    return {
        "id": str(ws.id),
        "api_key": raw_key,
        "message": "Workspace key replaced. Store it securely — it will not be displayed again.",
    }


def workspace_settings(ws: Workspace) -> dict[str, Any]:
    return {
        "fail_mode": ws.fail_mode,
        "groq_threshold": ws.groq_threshold,
        "block_threshold": ws.block_threshold,
        "review_threshold": ws.review_threshold,
        "default_deny": ws.default_deny,
        "jurisdiction": ws.jurisdiction,
        "industry": ws.industry,
        "compliance_frameworks": ws.compliance_frameworks or [],
        "ips_mode": ws.ips_mode or "block",
        "enforcement": ws.enforcement,
    }


def record_settings_change(db: AsyncSession, ws: Workspace, before: dict[str, Any]) -> None:
    """Add an audit entry naming the settings that changed, if any did."""
    diff = changes(before, workspace_settings(ws))
    if diff:
        add_audit_entry(
            db,
            ws,
            "workspace.settings_updated",
            "workspace",
            ws.id,
            f"Changed workspace settings: {', '.join(diff['after'])}",
            diff,
        )


class WorkspaceUpdate(BaseModel):
    fail_mode: str | None = None
    groq_threshold: float | None = None
    block_threshold: float | None = None
    review_threshold: float | None = None
    default_deny: bool | None = None
    jurisdiction: str | None = None
    industry: str | None = None
    compliance_frameworks: list[str] | None = None
    ips_mode: str | None = None
    enforcement: Literal["enforce", "log_only"] | None = None


@router.patch("/me")
async def update_my_workspace(
    body: WorkspaceUpdate,
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Update workspace configuration (thresholds, fail_mode, default_deny)."""
    before = workspace_settings(ws)
    if body.fail_mode is not None:
        if body.fail_mode not in ("open", "closed"):
            raise HTTPException(status_code=400, detail="fail_mode must be 'open' or 'closed'")
        ws.fail_mode = body.fail_mode
    if body.groq_threshold is not None:
        if not 0 <= body.groq_threshold <= 1:
            raise HTTPException(status_code=400, detail="groq_threshold must be between 0 and 1")
        ws.groq_threshold = body.groq_threshold
    if body.block_threshold is not None:
        if not 0 <= body.block_threshold <= 1:
            raise HTTPException(status_code=400, detail="block_threshold must be between 0 and 1")
        ws.block_threshold = body.block_threshold
    if body.review_threshold is not None:
        if not 0 <= body.review_threshold <= 1:
            raise HTTPException(status_code=400, detail="review_threshold must be between 0 and 1")
        ws.review_threshold = body.review_threshold
    if body.default_deny is not None:
        ws.default_deny = body.default_deny
    if body.jurisdiction is not None:
        ws.jurisdiction = body.jurisdiction
    if body.industry is not None:
        ws.industry = body.industry
    if body.compliance_frameworks is not None:
        ws.compliance_frameworks = body.compliance_frameworks
    if body.ips_mode is not None:
        valid_modes = {"monitor", "block", "block_and_suspend"}
        if body.ips_mode not in valid_modes:
            raise HTTPException(
                status_code=400, detail=f"ips_mode must be one of: {', '.join(valid_modes)}"
            )
        ws.ips_mode = body.ips_mode
    if body.enforcement is not None:
        ws.enforcement = body.enforcement
    record_settings_change(db, ws, before)
    await db.commit()
    await db.refresh(ws)
    return {"id": str(ws.id), "name": ws.name, **workspace_settings(ws)}
