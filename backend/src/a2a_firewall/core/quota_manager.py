from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any, TypedDict

from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from a2a_firewall.core.config import settings
from a2a_firewall.db.models import Account, AccountWorkspace, UsageMeter


class TierLimits(TypedDict):
    """Per-tier entitlements. ``None`` means unlimited."""

    inspections_per_month: int | None
    llm_layer_enabled: bool
    workspaces: int | None
    api_keys: int | None
    members: int | None
    log_retention_days: int
    dlp_vault: bool
    mcp_proxy: bool
    alerts: bool


TIER_LIMITS: dict[str, TierLimits] = {
    "free": {
        "inspections_per_month": 10_000,
        "llm_layer_enabled": False,
        "workspaces": 1,
        "api_keys": 2,
        "members": 1,
        "log_retention_days": 7,
        "dlp_vault": False,
        "mcp_proxy": False,
        "alerts": False,
    },
    "pro": {
        "inspections_per_month": 100_000,
        "llm_layer_enabled": True,
        "workspaces": 3,
        "api_keys": 10,
        "members": 1,
        "log_retention_days": 30,
        "dlp_vault": True,
        "mcp_proxy": True,
        "alerts": False,
    },
    "team": {
        "inspections_per_month": 500_000,
        "llm_layer_enabled": True,
        "workspaces": 10,
        "api_keys": 50,
        "members": 25,
        "log_retention_days": 90,
        "dlp_vault": True,
        "mcp_proxy": True,
        "alerts": True,
    },
    "enterprise": {
        "inspections_per_month": None,  # Unlimited
        "llm_layer_enabled": True,
        "workspaces": None,
        "api_keys": None,
        "members": None,
        "log_retention_days": 365,
        "dlp_vault": True,
        "mcp_proxy": True,
        "alerts": True,
    },
}


def effective_tier(subscribed: str | None) -> str:
    """The tier an account subscribed to, or the one everybody has here if that is higher."""
    tiers = list(TIER_LIMITS)
    return max(
        subscribed or "free",
        settings.DEFAULT_TIER,
        key=lambda tier: tiers.index(tier) if tier in tiers else 0,
    )


async def get_workspace_tier(workspace_id: uuid.UUID, db: AsyncSession) -> str:
    """Resolve the tier of the workspace owner."""
    # Find the owner of this workspace
    stmt = (
        select(Account)
        .join(AccountWorkspace)
        .where(AccountWorkspace.workspace_id == workspace_id, AccountWorkspace.role == "owner")
        .limit(1)
    )
    res = await db.execute(stmt)
    owner = res.scalar_one_or_none()
    return effective_tier(owner.tier if owner else None)


_UNLIMITED = 999_999_999


async def _limits_now(workspace_id: uuid.UUID, db: AsyncSession) -> dict[str, int | None]:
    """The limits of the owner's current tier, as a usage meter stores them."""
    limits = TIER_LIMITS.get(await get_workspace_tier(workspace_id, db), TIER_LIMITS["free"])
    per_month = limits["inspections_per_month"]
    return {
        "inspections_limit": per_month or _UNLIMITED,
        "llm_inspections_limit": per_month if limits["llm_layer_enabled"] else 0,
    }


async def get_or_create_usage_meter(workspace_id: uuid.UUID, db: AsyncSession) -> UsageMeter:
    """Retrieve or create the usage meter for the current month."""
    period = datetime.now(UTC).strftime("%Y-%m")
    stmt = select(UsageMeter).where(
        UsageMeter.workspace_id == workspace_id, UsageMeter.period == period
    )
    meter = (await db.execute(stmt)).scalar_one_or_none()
    if meter is None:
        # Another message may be the first of the month at the same moment
        await db.execute(
            insert(UsageMeter)
            .values(workspace_id=workspace_id, period=period, **await _limits_now(workspace_id, db))
            .on_conflict_do_nothing(index_elements=[UsageMeter.workspace_id, UsageMeter.period])
        )
        await db.commit()
        meter = (await db.execute(stmt)).scalar_one()
    return meter


async def check_tier_quota(
    workspace_id: uuid.UUID, db: AsyncSession
) -> tuple[bool, dict[str, Any]]:
    """Check if the workspace has remaining inspections for the month."""
    meter = await get_or_create_usage_meter(workspace_id, db)
    if meter.inspections_count >= meter.inspections_limit:
        # Since the month began, the owner may have moved to a tier with a higher limit
        limits = await _limits_now(workspace_id, db)
        if (limits["inspections_limit"] or 0) > meter.inspections_limit:
            await db.execute(
                update(UsageMeter).where(UsageMeter.id == meter.id).values(**limits),
                execution_options={"synchronize_session": False},
            )
            await db.commit()
            await db.refresh(meter)

    used = {"used": meter.inspections_count, "limit": meter.inspections_limit}
    return meter.inspections_count < meter.inspections_limit, used


async def record_inspection_usage(
    workspace_id: uuid.UUID, llm_called: bool, payload_size: int, db: AsyncSession
) -> None:
    """Increment the usage counters after an inspection."""
    meter = await get_or_create_usage_meter(workspace_id, db)
    # Counted by the database, so that messages at the same moment all count
    await db.execute(
        update(UsageMeter)
        .where(UsageMeter.id == meter.id)
        .values(
            inspections_count=UsageMeter.inspections_count + 1,
            llm_inspections_count=UsageMeter.llm_inspections_count + int(llm_called),
            api_calls_count=UsageMeter.api_calls_count + 1,
            bandwidth_bytes=UsageMeter.bandwidth_bytes + payload_size,
            updated_at=datetime.now(UTC),
        ),
        execution_options={"synchronize_session": False},
    )
    await db.commit()
