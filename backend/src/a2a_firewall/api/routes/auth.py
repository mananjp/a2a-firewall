"""Authentication endpoints — self-serve SaaS signup, JWT sessions, OAuth, and password auth.

Features:
- Self-serve registration + automatic Account and Workspace provisioning.
- Session tokens (JWT) for dashboard authentication alongside API keys.
- GET /v1/auth/me for fetching current account profile and workspaces.
- GitHub OAuth endpoints:
    - GET /v1/auth/oauth/github/url
    - POST /v1/auth/oauth/github/callback
- Joining a workspace through an invite link.
- Backward compatible with existing dev login (DEBUG=true) and production password auth.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import httpx
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, EmailStr
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from a2a_firewall.api.access import ACCESS_OFF, MEMBER, OWNER, account_access
from a2a_firewall.api.deps import get_current_account
from a2a_firewall.core.audit_logger import log_audit_event
from a2a_firewall.core.config import is_demo_email, settings
from a2a_firewall.core.jwt_auth import create_access_token
from a2a_firewall.core.security import generate_api_key, hash_api_key
from a2a_firewall.db.database import get_db
from a2a_firewall.db.models import (
    Account,
    AccountWorkspace,
    Agent,
    Workspace,
    WorkspaceMember,
)

router = APIRouter()
_ph = PasswordHasher()

# ---------------------------------------------------------------------------
# Request / response schemas
# ---------------------------------------------------------------------------


class LoginRequest(BaseModel):
    email: str
    password: str | None = None  # Optional for dev-mode compat


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str
    workspace_name: str | None = None
    full_name: str | None = None


class ChangePasswordRequest(BaseModel):
    email: EmailStr
    current_password: str
    new_password: str


class SetPasswordRequest(BaseModel):
    new_password: str


class InviteRequest(BaseModel):
    token: str


class AcceptInviteRequest(InviteRequest):
    password: str
    full_name: str | None = None


class OAuthCallbackRequest(BaseModel):
    code: str
    redirect_uri: str | None = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

MIN_PASSWORD_LENGTH = 8


def _validate_password(password: str) -> None:
    """Enforce minimum password complexity."""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise HTTPException(
            status_code=422,
            detail=f"Password must be at least {MIN_PASSWORD_LENGTH} characters.",
        )


def _hash_password(password: str) -> str:
    """Hash a password with Argon2id."""
    return _ph.hash(password)


def _verify_password(password_hash: str, password: str) -> bool:
    """Verify a password against an Argon2id hash."""
    try:
        return _ph.verify(password_hash, password)
    except VerifyMismatchError:
        return False


async def _workspace_for_email(db: AsyncSession, email: str) -> Workspace | None:
    """Find the workspace owned by an email, whatever its capitalisation.

    Older rows may hold capitals. If two rows differ only by case, the first one
    registered is the real owner's.
    """
    result = await db.execute(
        select(Workspace)
        .where(func.lower(Workspace.admin_email) == email.strip().lower())
        .order_by(Workspace.created_at.asc())
        .limit(1)
    )
    return result.scalar_one_or_none()


async def _account_for_email(db: AsyncSession, email: str) -> Account | None:
    result = await db.execute(
        select(Account)
        .where(func.lower(Account.email) == email.strip().lower())
        .order_by(Account.created_at.asc())
        .limit(1)
    )
    return result.scalar_one_or_none()


def _refuse_for_demo(email: str) -> None:
    if is_demo_email(email):
        raise HTTPException(
            status_code=403, detail="The shared demo account keeps its published password."
        )


def _check_password(stored_hash: str | None, password: str | None) -> None:
    """Reject the login unless the password matches the stored one.

    With no stored password there is nothing to check against, so the email
    alone must not be enough to get in (local development excepted).
    """
    if stored_hash:
        if not password or not _verify_password(stored_hash, password):
            raise HTTPException(status_code=401, detail="Invalid email or password.")
    elif not settings.DEBUG:
        raise HTTPException(
            status_code=401,
            detail=(
                "This workspace has no password yet. Sign in with your workspace key "
                "or GitHub, then set a password from the dashboard."
            ),
        )


async def _ensure_account_and_link(
    db: AsyncSession,
    email: str,
    ws: Workspace,
    password_hash: str | None = None,
    provider: str = "email",
    provider_user_id: str | None = None,
    full_name: str | None = None,
    avatar_url: str | None = None,
) -> tuple[Account, str]:
    """Ensure Account exists, link to Workspace, and return (Account, jwt_session_token)."""
    clean_email = email.strip().lower()
    account = await _account_for_email(db, clean_email)

    # Determine default tier: admin persona gets full enterprise access, others get tier-specific or free
    default_tier = "free"
    if clean_email == "admin@a2afirewall.dev":
        default_tier = "enterprise"
    elif clean_email == "auditor@a2afirewall.dev":
        default_tier = "team"
    elif clean_email in ("trial@a2afirewall.dev", "traffic@a2afirewall.dev"):
        default_tier = "pro"

    if not account:
        account = Account(
            email=clean_email,
            password_hash=password_hash,
            provider=provider,
            provider_user_id=provider_user_id,
            full_name=full_name or clean_email.split("@")[0],
            avatar_url=avatar_url,
            tier=default_tier,
        )
        db.add(account)
        await db.flush()
    else:
        if clean_email == "admin@a2afirewall.dev" and account.tier != "enterprise":
            account.tier = "enterprise"
        if password_hash and not account.password_hash:
            account.password_hash = password_hash
        if avatar_url and not account.avatar_url:
            account.avatar_url = avatar_url
        if full_name and not account.full_name:
            account.full_name = full_name

    # Ensure link in account_workspaces
    link_res = await db.execute(
        select(AccountWorkspace).where(
            AccountWorkspace.account_id == account.id,
            AccountWorkspace.workspace_id == ws.id,
        )
    )
    if not link_res.scalar_one_or_none():
        link = AccountWorkspace(
            account_id=account.id,
            workspace_id=ws.id,
            role=OWNER,
        )
        db.add(link)
        await db.flush()

    return account, _session_token(account, ws)


def _session_token(account: Account, ws: Workspace) -> str:
    return create_access_token(
        {
            "sub": str(account.id),
            "email": account.email,
            "workspace_id": str(ws.id),
            "tier": account.tier,
        }
    )


def _member_login(account: Account, ws: Workspace, message: str) -> dict[str, Any]:
    """Sign a member in. They never get the workspace key, which has full access."""
    return {
        "workspace_id": str(ws.id),
        "admin_email": ws.admin_email,
        "api_key": None,
        "session_token": _session_token(account, ws),
        "account": {
            "id": str(account.id),
            "email": account.email,
            "full_name": account.full_name,
            "avatar_url": account.avatar_url,
            "tier": account.tier,
        },
        "message": message,
    }


async def _joined_workspace(db: AsyncSession, account: Account) -> Workspace | None:
    """The first workspace this account was invited to and may still use."""
    result = await db.execute(
        select(AccountWorkspace, Workspace)
        .join(Workspace, Workspace.id == AccountWorkspace.workspace_id)
        .where(AccountWorkspace.account_id == account.id, AccountWorkspace.role == MEMBER)
        .order_by(AccountWorkspace.created_at.asc())
    )
    rows: list[tuple[AccountWorkspace, Workspace]] = [(row[0], row[1]) for row in result.all()]
    for link, ws in rows:
        if await account_access(db, account, link):
            return ws
    if rows:
        raise HTTPException(status_code=403, detail=ACCESS_OFF)
    return None


async def _pending_invite(db: AsyncSession, token: str) -> tuple[WorkspaceMember, Workspace]:
    """Find the member an invite token belongs to, and lock it so it is used once."""
    result = await db.execute(
        select(WorkspaceMember, Workspace)
        .join(Workspace, Workspace.id == WorkspaceMember.workspace_id)
        .where(
            WorkspaceMember.invite_token_hash == hash_api_key(token),
            WorkspaceMember.invite_expires_at > datetime.now(UTC),
            WorkspaceMember.is_active.is_(True),
        )
        .with_for_update(of=WorkspaceMember)
    )
    row = result.one_or_none()
    if row is None:
        raise HTTPException(
            status_code=404,
            detail="This invite link is no longer valid. Ask for a new one.",
        )
    return row[0], row[1]


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.post("/register")
async def register(body: RegisterRequest, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Create a new workspace with email + password authentication and SaaS Account."""
    _validate_password(body.password)
    email = body.email.strip().lower()

    # The new session belongs to this email's account, so the account must be new too
    if await _workspace_for_email(db, email) or await _account_for_email(db, email):
        raise HTTPException(
            status_code=409,
            detail="An account with this email already exists. Sign in instead.",
        )

    workspace_name = body.workspace_name or f"{email.split('@')[0]}'s workspace"
    new_raw, new_hash = generate_api_key("ws")
    pw_hash = _hash_password(body.password)

    ws = Workspace(
        name=workspace_name,
        admin_email=email,
        api_key_hash=new_hash,
        password_hash=pw_hash,
    )
    db.add(ws)
    await db.flush()

    account, session_token = await _ensure_account_and_link(
        db=db,
        email=email,
        ws=ws,
        password_hash=pw_hash,
        full_name=body.full_name,
    )

    await db.commit()
    await db.refresh(ws)
    await db.refresh(account)

    return {
        "workspace_id": str(ws.id),
        "admin_email": ws.admin_email,
        "api_key": new_raw,
        "session_token": session_token,
        "account": {
            "id": str(account.id),
            "email": account.email,
            "full_name": account.full_name,
            "avatar_url": account.avatar_url,
            "tier": account.tier,
        },
        "message": "Workspace created. Store the API key securely — it cannot be recovered.",
    }


@router.post("/login")
async def login(body: LoginRequest, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Authenticate and return an API key and JWT session token."""
    clean_email = body.email.strip().lower()

    # ── ADMIN PERSONA (FULL ENTERPRISE DEMO ACCESS) ──
    # admin@a2afirewall.dev provides instant, full-featured access to demo all capabilities when enabled
    if clean_email == "admin@a2afirewall.dev" and settings.ENABLE_DEMO_PERSONAS:
        result = await db.execute(select(Workspace).where(Workspace.admin_email == clean_email))
        ws = result.scalar_one_or_none()
        if not ws:
            new_raw, new_hash = generate_api_key("ws")
            ws = Workspace(
                name="Admin Demo Mesh",
                admin_email=clean_email,
                api_key_hash=new_hash,
                password_hash=_hash_password("admin12345"),
            )
            db.add(ws)
            await db.flush()
        else:
            new_raw, new_hash = generate_api_key("ws")
            ws.api_key_hash = new_hash
            if not ws.password_hash:
                ws.password_hash = _hash_password("admin12345")

        # Ensure default demo agents exist so Agent Mesh, SOC, & Simulation have live data immediately
        agent_check = await db.execute(select(Agent).where(Agent.workspace_id == ws.id))
        existing_agents = agent_check.scalars().all()
        if not existing_agents:
            demo_agents = [
                Agent(
                    workspace_id=ws.id,
                    name="ResearchAssistant",
                    description="Autonomous web research & document analysis agent",
                    api_key_hash=generate_api_key("ag")[1],
                    capabilities=["research", "web_search", "summarize"],
                    status="active",
                ),
                Agent(
                    workspace_id=ws.id,
                    name="CustomerSupportBot",
                    description="Frontline customer support and query responder",
                    api_key_hash=generate_api_key("ag")[1],
                    capabilities=["chat", "orders", "tickets"],
                    status="active",
                ),
                Agent(
                    workspace_id=ws.id,
                    name="DataSyncService",
                    description="Internal ETL microservice and data synchronization pipeline",
                    api_key_hash=generate_api_key("ag")[1],
                    capabilities=["database", "etl", "export"],
                    status="active",
                ),
            ]
            for ag in demo_agents:
                db.add(ag)
            await db.flush()

        account, session_token = await _ensure_account_and_link(
            db, clean_email, ws, full_name="Security Admin"
        )
        account.tier = "enterprise"
        await db.commit()
        await db.refresh(ws)
        await db.refresh(account)

        return {
            "workspace_id": str(ws.id),
            "admin_email": ws.admin_email,
            "api_key": new_raw,
            "session_token": session_token,
            "account": {
                "id": str(account.id),
                "email": account.email,
                "full_name": account.full_name or "Security Admin",
                "avatar_url": account.avatar_url,
                "tier": "enterprise",
            },
            "message": "Authenticated as Admin. Full Enterprise access granted for all features.",
        }

    # ── OTHER DEMO PERSONAS ──
    if settings.ENABLE_DEMO_PERSONAS and clean_email in (
        "auditor@a2afirewall.dev",
        "trial@a2afirewall.dev",
        "traffic@a2afirewall.dev",
    ):
        target_tier = "team" if clean_email.startswith("auditor") else "pro"
        result = await db.execute(select(Workspace).where(Workspace.admin_email == clean_email))
        ws = result.scalar_one_or_none()
        if not ws:
            new_raw, new_hash = generate_api_key("ws")
            ws = Workspace(
                name=f"{clean_email.split('@')[0].capitalize()} Demo Workspace",
                admin_email=clean_email,
                api_key_hash=new_hash,
            )
            db.add(ws)
            await db.flush()
        else:
            new_raw, new_hash = generate_api_key("ws")
            ws.api_key_hash = new_hash

        account, session_token = await _ensure_account_and_link(
            db, clean_email, ws, full_name=clean_email.split("@")[0].capitalize()
        )
        account.tier = target_tier
        await db.commit()
        await db.refresh(ws)
        await db.refresh(account)

        return {
            "workspace_id": str(ws.id),
            "admin_email": ws.admin_email,
            "api_key": new_raw,
            "session_token": session_token,
            "account": {
                "id": str(account.id),
                "email": account.email,
                "full_name": account.full_name,
                "avatar_url": account.avatar_url,
                "tier": account.tier,
            },
            "message": f"Demo persona connected ({target_tier.capitalize()} Tier).",
        }

    # ── STANDARD USER LOGIN (FREE TIER DEFAULT) ──
    ws = await _workspace_for_email(db, clean_email)
    existing_account = await _account_for_email(db, clean_email)

    if ws or existing_account:
        _check_password(
            (ws.password_hash if ws else None)
            or (existing_account.password_hash if existing_account else None),
            body.password,
        )
    if not ws and existing_account:
        joined = await _joined_workspace(db, existing_account)
        if joined:
            return _member_login(existing_account, joined, f"Signed in to {joined.name}")
    if not ws:
        # Auto-provision new Free tier workspace and account
        if not settings.DEBUG and not body.password:
            raise HTTPException(status_code=401, detail="Password is required.")
        new_raw, new_hash = generate_api_key("ws")
        pw_hash = _hash_password(body.password) if body.password else None
        ws = Workspace(
            name=f"{clean_email.split('@')[0]}'s workspace",
            admin_email=clean_email,
            api_key_hash=new_hash,
            password_hash=pw_hash,
        )
        db.add(ws)
        await db.flush()
        account, session_token = await _ensure_account_and_link(
            db, clean_email, ws, password_hash=pw_hash
        )
        if not existing_account:
            account.tier = "free"
        await db.commit()
        await db.refresh(ws)
        await db.refresh(account)

        return {
            "workspace_id": str(ws.id),
            "admin_email": ws.admin_email,
            "api_key": new_raw,
            "session_token": session_token,
            "account": {
                "id": str(account.id),
                "email": account.email,
                "full_name": account.full_name,
                "avatar_url": account.avatar_url,
                "tier": account.tier,
            },
            "message": "Welcome! Free tier workspace provisioned. Upgrade anytime from Billing.",
        }

    # Existing workspace sign-in
    new_raw, new_hash = generate_api_key("ws")
    ws.api_key_hash = new_hash
    account, session_token = await _ensure_account_and_link(db, clean_email, ws)
    await db.commit()
    await db.refresh(ws)
    await db.refresh(account)

    return {
        "workspace_id": str(ws.id),
        "admin_email": ws.admin_email,
        "api_key": new_raw,
        "session_token": session_token,
        "account": {
            "id": str(account.id),
            "email": account.email,
            "full_name": account.full_name,
            "avatar_url": account.avatar_url,
            "tier": account.tier,
        },
        "message": f"Login successful. Active plan: {account.tier.capitalize()}",
    }


@router.get("/me")
async def get_me(
    account: Account = Depends(get_current_account),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Retrieve current account details and affiliated workspaces."""
    own_ws = await _workspace_for_email(db, account.email)
    has_password = is_demo_email(account.email) or bool(
        account.password_hash or (own_ws and own_ws.password_hash)
    )
    result = await db.execute(
        select(Workspace, AccountWorkspace)
        .join(AccountWorkspace, AccountWorkspace.workspace_id == Workspace.id)
        .where(AccountWorkspace.account_id == account.id)
        .order_by(AccountWorkspace.created_at.asc())
    )
    workspaces = []
    for ws, link in result.all():
        access = await account_access(db, account, link)
        if access:
            workspaces.append(
                {
                    "id": str(ws.id),
                    "name": ws.name,
                    "admin_email": ws.admin_email,
                    "role": access.role,
                    "fail_mode": ws.fail_mode,
                    "ips_mode": ws.ips_mode,
                }
            )
    return {
        "account": {
            "id": str(account.id),
            "email": account.email,
            "full_name": account.full_name,
            "avatar_url": account.avatar_url,
            "tier": account.tier,
            "provider": account.provider,
            "has_password": has_password,
            "created_at": account.created_at.isoformat() if account.created_at else None,
        },
        "workspaces": workspaces,
    }


@router.post("/invite")
async def view_invite(body: InviteRequest, db: AsyncSession = Depends(get_db)) -> dict[str, Any]:
    """Show who invited you and as what, before joining."""
    member, ws = await _pending_invite(db, body.token)
    return {
        "workspace_name": ws.name,
        "email": member.email,
        "name": member.name,
        "role": member.role,
        "has_account": await _account_for_email(db, member.email) is not None,
    }


@router.post("/invite/accept")
async def accept_invite(
    body: AcceptInviteRequest, db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    """Join a workspace. New people choose a password; existing users confirm theirs."""
    member, ws = await _pending_invite(db, body.token)
    account = await _account_for_email(db, member.email)
    if account:
        own_ws = await _workspace_for_email(db, member.email)
        _check_password(
            (own_ws.password_hash if own_ws else None) or account.password_hash, body.password
        )
    else:
        _validate_password(body.password)
        account = Account(
            email=member.email.strip().lower(),
            password_hash=_hash_password(body.password),
            full_name=body.full_name or member.name,
            tier="free",
        )
        db.add(account)
        await db.flush()

    linked = await db.execute(
        select(AccountWorkspace.id).where(
            AccountWorkspace.account_id == account.id, AccountWorkspace.workspace_id == ws.id
        )
    )
    if linked.scalar_one_or_none() is None:
        db.add(AccountWorkspace(account_id=account.id, workspace_id=ws.id, role=MEMBER))
    member.invite_token_hash = None
    member.invite_expires_at = None
    await db.commit()

    await log_audit_event(
        workspace_id=ws.id,
        action="rbac.member_joined",
        entity_type="member",
        entity_id=str(member.id),
        actor_email=account.email,
        actor_id=str(account.id),
        description=f"'{account.email}' joined with the role '{member.role}'",
        db=db,
    )
    return _member_login(account, ws, f"Welcome to {ws.name}")


@router.get("/oauth/github/url")
async def get_github_oauth_url() -> dict[str, str]:
    """Return the GitHub OAuth initiation URL for self-serve sign-in."""
    client_id = settings.GITHUB_CLIENT_ID
    if not client_id:
        # Dev fallback URL
        return {
            "url": "https://github.com/login/oauth/authorize?scope=user:email",
            "warning": "GITHUB_CLIENT_ID is not configured in environment.",
        }
    return {
        "url": f"https://github.com/login/oauth/authorize?client_id={client_id}&scope=user:email"
    }


@router.post("/oauth/github/callback")
async def github_oauth_callback(
    body: OAuthCallbackRequest, db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    """Exchange GitHub authorization code for user info and log in or register account."""
    if not settings.GITHUB_CLIENT_ID or not settings.GITHUB_CLIENT_SECRET:
        # If in test/dev without OAuth app configured, return 501 or test mock
        raise HTTPException(
            status_code=501,
            detail="GitHub OAuth is not configured on this server.",
        )

    # 1. Exchange code for GitHub access token
    async with httpx.AsyncClient(timeout=10.0) as client:
        token_resp = await client.post(
            "https://github.com/login/oauth/access_token",
            headers={"Accept": "application/json"},
            data={
                "client_id": settings.GITHUB_CLIENT_ID,
                "client_secret": settings.GITHUB_CLIENT_SECRET,
                "code": body.code,
            },
        )
        token_data = token_resp.json()
        gh_access_token = token_data.get("access_token")
        if not gh_access_token:
            raise HTTPException(
                status_code=400,
                detail=f"Failed to authenticate with GitHub: {token_data.get('error_description', 'No token')}",
            )

        # 2. Get user info
        user_resp = await client.get(
            "https://api.github.com/user",
            headers={
                "Authorization": f"Bearer {gh_access_token}",
                "Accept": "application/json",
            },
        )
        gh_user = user_resp.json()

        # 3. Get primary verified email if not public in profile
        email = gh_user.get("email")
        if not email:
            emails_resp = await client.get(
                "https://api.github.com/user/emails",
                headers={
                    "Authorization": f"Bearer {gh_access_token}",
                    "Accept": "application/json",
                },
            )
            for item in emails_resp.json():
                if item.get("primary") and item.get("verified"):
                    email = item.get("email")
                    break
        if not email:
            raise HTTPException(
                status_code=400, detail="No verified email found on GitHub account."
            )

    clean_email = email.strip().lower()

    # Find or create Workspace
    ws = await _workspace_for_email(db, clean_email)
    new_raw, new_hash = generate_api_key("ws")

    if not ws:
        ws_name = f"{gh_user.get('login', clean_email.split('@')[0])}'s workspace"
        ws = Workspace(
            name=ws_name,
            admin_email=clean_email,
            api_key_hash=new_hash,
        )
        db.add(ws)
        await db.flush()
    else:
        # Rotate API key on login
        ws.api_key_hash = new_hash

    # Ensure Account
    account, session_token = await _ensure_account_and_link(
        db=db,
        email=clean_email,
        ws=ws,
        provider="github",
        provider_user_id=str(gh_user.get("id", "")),
        full_name=gh_user.get("name") or gh_user.get("login"),
        avatar_url=gh_user.get("avatar_url"),
    )

    await db.commit()
    await db.refresh(ws)
    await db.refresh(account)

    return {
        "workspace_id": str(ws.id),
        "admin_email": ws.admin_email,
        "api_key": new_raw,
        "session_token": session_token,
        "account": {
            "id": str(account.id),
            "email": account.email,
            "full_name": account.full_name,
            "avatar_url": account.avatar_url,
            "tier": account.tier,
        },
        "message": "GitHub login successful.",
    }


@router.post("/change-password")
async def change_password(
    body: ChangePasswordRequest, db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    """Change workspace password. Requires the current password."""
    _refuse_for_demo(body.email)
    _validate_password(body.new_password)

    ws = await _workspace_for_email(db, body.email)

    if not ws or not ws.password_hash:
        raise HTTPException(
            status_code=401,
            detail="Invalid email or current password.",
        )

    if not _verify_password(ws.password_hash, body.current_password):
        raise HTTPException(
            status_code=401,
            detail="Invalid email or current password.",
        )

    new_hash = _hash_password(body.new_password)
    ws.password_hash = new_hash

    # Also update account if present
    account = await _account_for_email(db, body.email)
    if account:
        account.password_hash = new_hash

    await db.commit()

    return {"message": "Password changed successfully."}


@router.post("/set-password")
async def set_password(
    body: SetPasswordRequest,
    account: Account = Depends(get_current_account),
    db: AsyncSession = Depends(get_db),
) -> dict[str, Any]:
    """Give a signed-in owner without a password their first one.

    Changing an existing password needs the old one: see /change-password.
    """
    _refuse_for_demo(account.email)
    _validate_password(body.new_password)
    ws = await _workspace_for_email(db, account.email)
    if account.password_hash or (ws and ws.password_hash):
        raise HTTPException(status_code=409, detail="This account already has a password.")
    if not ws:
        raise HTTPException(status_code=404, detail="Workspace not found")

    new_hash = _hash_password(body.new_password)
    account.password_hash = new_hash
    ws.password_hash = new_hash
    # Anyone could have signed in before the password existed, so replace the key
    new_raw, ws.api_key_hash = generate_api_key("ws")
    await db.commit()

    return {"message": "Password set.", "api_key": new_raw}
