"""Role-Based Access Control (RBAC) and Organization Member routes."""

from __future__ import annotations

import secrets
import uuid
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from a2a_firewall.api.access import MEMBER, member_for, member_permissions, role_permissions
from a2a_firewall.api.deps import get_current_workspace
from a2a_firewall.core.actor import get_actor
from a2a_firewall.core.audit_logger import log_audit_event
from a2a_firewall.core.rbac_manager import (
    ALL_PERMISSIONS,
    STANDARD_ROLES,
    expand,
    grants,
    is_known_permission,
)
from a2a_firewall.core.security import hash_api_key
from a2a_firewall.db.database import get_db
from a2a_firewall.db.models import (
    Account,
    AccountWorkspace,
    CustomRole,
    Workspace,
    WorkspaceMember,
)

router = APIRouter()

INVITE_VALID_FOR = timedelta(days=7)


def _refuse_escalation(permissions: Iterable[str]) -> None:
    """Nobody can hand out, or change, more access than they have themselves."""
    held = get_actor().permissions
    wanted = set(permissions)
    if "*" in held:
        return
    missing = [p for p in sorted(expand(wanted)) if not grants(held, p)]
    if "*" in wanted or missing:
        raise HTTPException(
            403,
            "You cannot give or change access that you do not have yourself: "
            + ", ".join(missing or ["full access"]),
        )


def _check_known(permissions: Iterable[str]) -> None:
    unknown = [p for p in permissions if not is_known_permission(p)]
    if unknown:
        raise HTTPException(400, f"Unknown permissions: {', '.join(unknown)}")


async def _editable_member(member_id: str, ws: Workspace, db: AsyncSession) -> WorkspaceMember:
    """Load a member the caller is allowed to change."""
    try:
        m_uuid = uuid.UUID(member_id)
    except ValueError as e:
        raise HTTPException(400, "Invalid member_id UUID") from e
    res = await db.execute(
        select(WorkspaceMember).where(
            WorkspaceMember.id == m_uuid, WorkspaceMember.workspace_id == ws.id
        )
    )
    member = res.scalar_one_or_none()
    if not member:
        raise HTTPException(404, "Member not found")
    email = member.email.strip().lower()
    if email == ws.admin_email.strip().lower():
        raise HTTPException(409, "The workspace owner always has full access.")
    if email == get_actor().name.strip().lower():
        raise HTTPException(409, "You cannot change your own access. Ask another administrator.")
    _refuse_escalation(await member_permissions(db, member))
    return member


def _new_invite(member: WorkspaceMember) -> dict[str, Any]:
    """Replace the member's invite. The token is only ever shown here."""
    token = secrets.token_urlsafe(32)
    member.invite_token_hash = hash_api_key(token)
    member.invite_expires_at = datetime.now(UTC) + INVITE_VALID_FOR
    return {"invite_token": token, "invite_expires_at": member.invite_expires_at.isoformat()}


async def _joined_emails(ws_id: uuid.UUID, db: AsyncSession) -> set[str]:
    res = await db.execute(
        select(func.lower(Account.email))
        .join(AccountWorkspace, AccountWorkspace.account_id == Account.id)
        .where(AccountWorkspace.workspace_id == ws_id)
    )
    return set(res.scalars().all())


class MemberCreate(BaseModel):
    email: str
    name: str
    role: str = Field(
        "developer",
        description="admin, security_admin, soc_analyst, auditor, developer, viewer, or custom role name",
    )
    permissions: list[str] = Field(
        default_factory=list, description="Explicit fine-grained capability grants"
    )


class MemberUpdate(BaseModel):
    name: str | None = None
    role: str | None = None
    permissions: list[str] | None = None
    is_active: bool | None = None


class CustomRoleCreate(BaseModel):
    name: str
    description: str | None = None
    permissions: list[str]


@router.get("/permissions")
async def list_permissions() -> dict[str, Any]:
    """List all available fine-grained permission capabilities with human-readable descriptions."""
    return {
        "permissions": ALL_PERMISSIONS,
        "standard_roles": STANDARD_ROLES,
    }


@router.get("/roles")
async def list_roles(
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """List all standard and custom roles configured in the workspace."""
    custom_res = await db.execute(select(CustomRole).where(CustomRole.workspace_id == ws.id))
    custom_roles = custom_res.scalars().all()

    return {
        "standard_roles": STANDARD_ROLES,
        "custom_roles": [
            {
                "id": str(r.id),
                "name": r.name,
                "description": r.description,
                "permissions": r.permissions,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in custom_roles
        ],
    }


@router.post("/roles")
async def create_custom_role(
    body: CustomRoleCreate,
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Create a new custom role with selected permissions."""
    name = body.name.strip()
    if not name or name.lower() in {*STANDARD_ROLES, "owner"}:
        raise HTTPException(400, f"'{body.name}' is a reserved role name")
    if await role_permissions(db, ws.id, name) is not None:
        raise HTTPException(409, f"A role named '{name}' already exists")
    _check_known(body.permissions)
    _refuse_escalation(body.permissions)
    role = CustomRole(
        workspace_id=ws.id,
        name=name,
        description=body.description,
        permissions=body.permissions,
    )
    db.add(role)
    await db.commit()
    await db.refresh(role)

    await log_audit_event(
        workspace_id=ws.id,
        action="rbac.custom_role_created",
        entity_type="role",
        entity_id=str(role.id),
        description=f"Created custom role '{role.name}' with {len(role.permissions)} permissions",
        db=db,
    )

    return {
        "id": str(role.id),
        "name": role.name,
        "description": role.description,
        "permissions": role.permissions,
    }


@router.get("/members")
async def list_members(
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> list[dict[str, Any]]:
    """List all team members and their active roles & permission capabilities."""
    res = await db.execute(
        select(WorkspaceMember)
        .where(WorkspaceMember.workspace_id == ws.id)
        .order_by(WorkspaceMember.created_at)
    )
    members = res.scalars().all()

    # The owner is always listed
    owner = ws.admin_email.strip().lower()
    if not any(m.email.strip().lower() == owner for m in members):
        owner_row = WorkspaceMember(
            workspace_id=ws.id,
            email=ws.admin_email,
            name=ws.name,
            role="admin",
            permissions=["*"],
            is_active=True,
        )
        db.add(owner_row)
        await db.commit()
        await db.refresh(owner_row)
        members = [owner_row, *members]

    joined = await _joined_emails(ws.id, db)
    now = datetime.now(UTC)
    out = []
    for m in members:
        email = m.email.strip().lower()
        invited = bool(m.invite_token_hash and m.invite_expires_at and m.invite_expires_at > now)
        out.append(
            {
                "id": str(m.id),
                "email": m.email,
                "name": m.name,
                "role": m.role,
                "permissions": m.permissions,
                "effective_permissions": sorted(expand(await member_permissions(db, m))),
                "is_active": m.is_active,
                "is_owner": email == owner,
                "status": "joined"
                if email == owner or email in joined
                else ("invited" if invited else "not_joined"),
                "scim_external_id": m.scim_external_id,
                "created_at": m.created_at.isoformat() if m.created_at else None,
            }
        )
    return out


@router.post("/members")
async def invite_member(
    body: MemberCreate,
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Add a member and return a one-time invite link token for them to join with."""
    email = body.email.strip().lower()
    if email == ws.admin_email.strip().lower() or await member_for(db, ws.id, email):
        raise HTTPException(409, f"Member with email '{email}' is already in this workspace")
    from_role = await role_permissions(db, ws.id, body.role)
    if from_role is None:
        raise HTTPException(400, f"There is no role named '{body.role}'")
    _check_known(body.permissions)
    _refuse_escalation([*from_role, *body.permissions])

    member = WorkspaceMember(
        workspace_id=ws.id,
        email=email,
        name=body.name,
        role=body.role,
        permissions=body.permissions,
        is_active=True,
    )
    invite = _new_invite(member)
    db.add(member)
    await db.commit()
    await db.refresh(member)

    await log_audit_event(
        workspace_id=ws.id,
        action="rbac.member_added",
        entity_type="member",
        entity_id=str(member.id),
        description=f"Added workspace member '{member.name}' ({member.email}) with role '{member.role}'",
        diff={"email": member.email, "role": member.role, "permissions": member.permissions},
        db=db,
    )

    return {
        "id": str(member.id),
        "email": member.email,
        "name": member.name,
        "role": member.role,
        "permissions": member.permissions,
        "is_active": member.is_active,
        **invite,
    }


@router.post("/members/{member_id}/invite")
async def renew_invite(
    member_id: str,
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Make a new invite link for someone who has not joined yet. The old one stops working."""
    member = await _editable_member(member_id, ws, db)
    if member.email.strip().lower() in await _joined_emails(ws.id, db):
        raise HTTPException(409, "This member has already joined.")
    invite = _new_invite(member)
    await db.commit()
    await log_audit_event(
        workspace_id=ws.id,
        action="rbac.invite_created",
        entity_type="member",
        entity_id=member_id,
        description=f"Created an invite link for '{member.email}'",
        db=db,
    )
    return invite


@router.patch("/members/{member_id}")
async def update_member(
    member_id: str,
    body: MemberUpdate,
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Update role, permission grants, or active status of a team member."""
    member = await _editable_member(member_id, ws, db)
    if body.role is not None:
        from_role = await role_permissions(db, ws.id, body.role)
        if from_role is None:
            raise HTTPException(400, f"There is no role named '{body.role}'")
        _refuse_escalation(from_role)
    if body.permissions is not None:
        _check_known(body.permissions)
        _refuse_escalation(body.permissions)

    before = {"role": member.role, "permissions": member.permissions, "is_active": member.is_active}

    if body.name is not None:
        member.name = body.name
    if body.role is not None:
        member.role = body.role
    if body.permissions is not None:
        member.permissions = body.permissions
    if body.is_active is not None:
        member.is_active = body.is_active

    member.updated_at = datetime.utcnow()
    await db.commit()
    await db.refresh(member)

    await log_audit_event(
        workspace_id=ws.id,
        action="rbac.member_updated",
        entity_type="member",
        entity_id=str(member.id),
        description=f"Updated member '{member.name}' ({member.email})",
        diff={"before": before, "after": body.model_dump(exclude_unset=True)},
        db=db,
    )

    return {
        "id": str(member.id),
        "email": member.email,
        "name": member.name,
        "role": member.role,
        "permissions": member.permissions,
        "is_active": member.is_active,
    }


@router.delete("/members/{member_id}")
async def remove_member(
    member_id: str,
    ws: Workspace = Depends(get_current_workspace),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Remove a member from the workspace."""
    member = await _editable_member(member_id, ws, db)
    email_copy = member.email
    await db.delete(member)
    # Without this link their session stops working at once
    await db.execute(
        delete(AccountWorkspace).where(
            AccountWorkspace.workspace_id == ws.id,
            AccountWorkspace.role == MEMBER,
            AccountWorkspace.account_id.in_(
                select(Account.id).where(func.lower(Account.email) == email_copy.strip().lower())
            ),
        )
    )
    await db.commit()

    await log_audit_event(
        workspace_id=ws.id,
        action="rbac.member_removed",
        entity_type="member",
        entity_id=member_id,
        description=f"Removed member '{email_copy}' from workspace",
        db=db,
    )

    return {"status": "success", "removed_email": email_copy}
