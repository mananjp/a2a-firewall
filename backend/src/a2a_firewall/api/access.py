"""Who is making a request, and what their role lets them do.

The workspace owner, the workspace key and API keys can do everything. Invited
members can only use the routes listed in ROUTE_PERMISSIONS, and only with the
matching permission. A route missing from that list is closed to members, so a
new endpoint cannot be left open by accident.
"""

from __future__ import annotations

import re
import uuid
from typing import NamedTuple

from fastapi import HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from a2a_firewall.core.actor import ALL, Actor, set_actor
from a2a_firewall.core.rbac_manager import ALL_PERMISSIONS, STANDARD_ROLES, grants
from a2a_firewall.db.models import Account, AccountWorkspace, CustomRole, WorkspaceMember

OWNER = "owner"
MEMBER = "member"
ACCESS_OFF = "Your access to this workspace has been turned off. Ask its administrator."

# (method, path, permission). First match wins. None: open to every member.
_R = tuple[str, str, str | None]
_ROUTES: tuple[_R, ...] = (
    ("GET", r"/v1/workspaces/me", None),
    ("PATCH", r"/v1/workspaces/me", "policies:write"),
    ("POST", r"/v1/workspaces/me/rotate-key", "keys:manage"),
    ("POST", r"/v1/agents/(stop-all|resume-all)", "soc:write"),
    ("GET", r"/v1/(agents|schemas)(/.*)?", "agents:read"),
    ("*", r"/v1/(agents|schemas)(/.*)?", "agents:write"),
    ("GET", r"/v1/identity/.*", "agents:read"),
    ("POST", r"/v1/identity/.*", "agents:write"),
    # These act as an agent, or create demo agents
    ("POST", r"/v1/firewall/(inspect|inspect-response)", "agents:write"),
    ("POST", r"/v1/(demo|simulation)/.*", "agents:write"),
    ("POST", r"/v1/memory/.*", "agents:write"),
    ("GET", r"/v1/memory/.*", "agents:read"),
    ("POST", r"/v1/delegation/(verify|check-capability)", "agents:read"),
    ("POST", r"/v1/delegation/(mint|attenuate)", "agents:write"),
    ("GET", r"/v1/delegation/chain/.*", "audit:read"),
    ("GET", r"/v1/(tasks|violations|stats|workflows|soc|cve)(/.*)?", "soc:read"),
    ("PATCH", r"/v1/violations/[^/]+/resolve", "soc:write"),
    ("PATCH", r"/v1/soc/alerts/.*", "soc:write"),
    ("POST", r"/v1/workflows/[^/]+/(quarantine|release)", "soc:write"),
    ("GET", r"/v1/taxii/.*", "soc:read"),
    ("*", r"/v1/taxii/.*", "soc:write"),
    ("GET", r"/v1/telemetry/.*", "telemetry:read"),
    ("GET", r"/v1/review", "review:read"),
    ("POST", r"/v1/review/[^/]+/decide", "review:decide"),
    ("GET", r"/v1/policies", "policies:read"),
    ("*", r"/v1/policies(/.*)?", "policies:write"),
    ("GET", r"/v1/ips/.*", "policies:read"),
    ("PATCH", r"/v1/ips/mode", "policies:write"),
    ("POST", r"/v1/ips/agents/[^/]+/reinstate", "agents:write"),
    ("GET", r"/v1/audit/logs/export", "audit:export"),
    ("GET", r"/v1/(audit|evidence)(/.*)?", "audit:read"),
    ("GET", r"/v1/compliance/export-bundle", "audit:export"),
    ("GET", r"/v1/compliance/.*", "compliance:read"),
    ("POST", r"/v1/compliance/(apply|remove)", "compliance:manage"),
    ("GET", r"/v1/spend/.*", "spend:read"),
    ("*", r"/v1/spend/.*", "spend:manage"),
    ("GET", r"/v1/rbac/.*", "members:read"),
    ("*", r"/v1/rbac/.*", "members:manage"),
    ("*", r"/scim/v2/tokens", "scim:manage"),
    ("GET", r"/v1/retention/.*", "retention:read"),
    ("*", r"/v1/retention/.*", "retention:manage"),
    ("GET", r"/v1/network/.*", "network:read"),
    ("POST", r"/v1/network/test", "network:read"),
    ("*", r"/v1/network/.*", "network:manage"),
    ("GET", r"/v1/dlp/policy", "policies:read"),
    ("POST", r"/v1/dlp/detokenize", "dlp:detokenize"),
    ("*", r"/v1/dlp/.*", "dlp:manage"),
    ("*", r"/v1/settings/.*", "keys:manage"),
    ("*", r"/v1/api-keys(/.*)?", "keys:manage"),
)
ROUTE_PERMISSIONS = tuple((m, re.compile(path), perm) for m, path, perm in _ROUTES)


def route_permission(method: str, path: str) -> tuple[bool, str | None]:
    """Return (is the route open to members at all, permission it needs)."""
    path = path.rstrip("/")
    for allowed_method, pattern, permission in ROUTE_PERMISSIONS:
        if allowed_method in ("*", method) and pattern.fullmatch(path):
            return True, permission
    return False, None


async def member_for(
    db: AsyncSession, workspace_id: uuid.UUID, email: str
) -> WorkspaceMember | None:
    result = await db.execute(
        select(WorkspaceMember)
        .where(
            WorkspaceMember.workspace_id == workspace_id,
            func.lower(WorkspaceMember.email) == email.strip().lower(),
        )
        .order_by(WorkspaceMember.created_at.asc())
        .limit(1)
    )
    return result.scalar_one_or_none()


async def role_permissions(
    db: AsyncSession, workspace_id: uuid.UUID, role: str
) -> frozenset[str] | None:
    """Permissions of a built-in or custom role, or None if there is no such role."""
    if role in STANDARD_ROLES:
        return frozenset(STANDARD_ROLES[role]["permissions"])
    result = await db.execute(
        select(CustomRole.permissions)
        .where(CustomRole.workspace_id == workspace_id, CustomRole.name == role)
        .limit(1)
    )
    custom = result.scalar_one_or_none()
    return None if custom is None else frozenset(custom)


async def member_permissions(db: AsyncSession, member: WorkspaceMember) -> frozenset[str]:
    """Everything a member may do: their role plus any extra grants."""
    from_role = await role_permissions(db, member.workspace_id, member.role)
    return (from_role or frozenset()) | frozenset(member.permissions or [])


class Access(NamedTuple):
    role: str
    permissions: frozenset[str]


async def account_access(
    db: AsyncSession, account: Account, link: AccountWorkspace
) -> Access | None:
    """What an account may do in a workspace, or None if its access is turned off."""
    if link.role == OWNER:
        return Access(OWNER, ALL)
    member = await member_for(db, link.workspace_id, account.email)
    if member is None or not member.is_active:
        return None
    return Access(member.role, await member_permissions(db, member))


async def authorize_session(
    db: AsyncSession, request: Request | None, link: AccountWorkspace
) -> None:
    """Let a signed-in user use this route, or raise 403. Also records who they are."""
    result = await db.execute(select(Account).where(Account.id == link.account_id))
    account = result.scalar_one_or_none()
    if account is None:
        raise HTTPException(status_code=401, detail="Invalid or expired session token")
    access = await account_access(db, account, link)
    if access is None:
        raise HTTPException(status_code=403, detail=ACCESS_OFF)
    set_actor(Actor(account.email, "user", account.id, access.role, access.permissions))
    if "*" in access.permissions:
        return
    known, needed = route_permission(request.method, request.url.path) if request else (False, None)
    if not known:
        raise HTTPException(
            status_code=403, detail="Only a workspace administrator can use this feature."
        )
    if needed and not grants(access.permissions, needed):
        raise HTTPException(
            status_code=403,
            detail=(
                f"Your role does not allow this. It needs the '{needed}' permission: "
                f"{ALL_PERMISSIONS[needed]}."
            ),
        )
