"""Spend limit and cost governance engine.

Calculates estimated token usage & financial costs for inspections and LLM calls,
enforces org-level and agent-level monthly budgets and token caps, and records immutable spend ledgers.
"""

from __future__ import annotations

import math
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import or_, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from a2a_firewall.db.models import AgentSpendLimit, SpendLedger, WorkspaceSpendLimit

# Default cost estimates ($ per 1M tokens) for known models
MODEL_COST_PER_MILLION_TOKENS: dict[str, float] = {
    "openai/gpt-oss-120b": 0.59,
    "llama-3.3-70b-versatile": 0.59,
    "llama-3.1-8b-instant": 0.05,
    "mixtral-8x7b-32768": 0.24,
    "default": 0.50,
}


def estimate_tokens(payload: dict[str, Any] | str) -> int:
    """Rough heuristic estimate of tokens from payload (~4 chars per token + base framing)."""
    if isinstance(payload, str):
        char_count = len(payload)
    else:
        import json

        char_count = len(json.dumps(payload))
    return max(16, math.ceil(char_count / 4.0) + 12)


def calculate_cost_usd(tokens: int, model_name: str | None = None) -> float:
    """Calculate cost in USD based on tokens used and model rate."""
    model_key = (model_name or "default").lower()
    rate = MODEL_COST_PER_MILLION_TOKENS.get(model_key, MODEL_COST_PER_MILLION_TOKENS["default"])
    return round((tokens / 1_000_000.0) * rate, 6)


def budget_month_start(now: datetime, reset_day: int) -> datetime:
    """When the budget month that ``now`` is in began."""
    start = now.replace(day=reset_day, hour=0, minute=0, second=0, microsecond=0)
    if start > now:
        last_month = now.replace(day=1) - timedelta(days=1)
        start = start.replace(year=last_month.year, month=last_month.month)
    return start


async def get_or_create_workspace_spend_limit(
    workspace_id: uuid.UUID, db: AsyncSession
) -> WorkspaceSpendLimit:
    """Retrieve the workspace spend limits with what was used in the current budget month."""
    now = datetime.now(UTC)
    stmt = select(WorkspaceSpendLimit).where(WorkspaceSpendLimit.workspace_id == workspace_id)
    ws_limit = (await db.execute(stmt)).scalar_one_or_none()
    if ws_limit is None:
        # The defaults are in the model. Another message may be the first at the same moment.
        await db.execute(
            insert(WorkspaceSpendLimit)
            .values(workspace_id=workspace_id, last_reset_at=now)
            .on_conflict_do_nothing(index_elements=[WorkspaceSpendLimit.workspace_id])
        )
        await db.commit()
        ws_limit = (await db.execute(stmt)).scalar_one()

    month_start = budget_month_start(now, ws_limit.reset_day_of_month or 1)
    if ws_limit.last_reset_at is None or ws_limit.last_reset_at < month_start:
        await _start_new_month(workspace_id, month_start, now, db)
        await db.refresh(ws_limit)
    return ws_limit


async def _start_new_month(
    workspace_id: uuid.UUID, month_start: datetime, now: datetime, db: AsyncSession
) -> None:
    """Set what was used back to zero, for the workspace and its agents."""
    nothing_used = {"current_spend_usd": 0.0, "current_tokens": 0}
    reset = await db.execute(
        update(WorkspaceSpendLimit)
        .where(
            WorkspaceSpendLimit.workspace_id == workspace_id,
            or_(
                WorkspaceSpendLimit.last_reset_at.is_(None),
                WorkspaceSpendLimit.last_reset_at < month_start,
            ),
        )
        .values(last_reset_at=now, **nothing_used),
        execution_options={"synchronize_session": False},
    )
    if reset.rowcount:  # and not by another message in the meantime
        await db.execute(
            update(AgentSpendLimit)
            .where(AgentSpendLimit.workspace_id == workspace_id)
            .values(**nothing_used),
            execution_options={"synchronize_session": False},
        )
    await db.commit()


async def check_spend_limits(
    workspace_id: uuid.UUID,
    agent_id: uuid.UUID | None,
    estimated_tokens: int,
    db: AsyncSession,
) -> dict[str, Any]:
    """Verify if the inspection or agent action is allowed under current spend limits."""
    ws_limit = await get_or_create_workspace_spend_limit(workspace_id, db)
    estimated_cost = calculate_cost_usd(estimated_tokens)

    # 1. Check workspace org limit
    is_ws_spend_capped = (ws_limit.current_spend_usd + estimated_cost) > ws_limit.monthly_budget_usd
    is_ws_tokens_capped = (ws_limit.current_tokens + estimated_tokens) > ws_limit.token_budget

    if (is_ws_spend_capped or is_ws_tokens_capped) and ws_limit.hard_limit_action == "block":
        return {
            "allowed": False,
            "reason": "workspace_spend_limit_exceeded",
            "details": {
                "monthly_budget_usd": ws_limit.monthly_budget_usd,
                "current_spend_usd": ws_limit.current_spend_usd,
                "token_budget": ws_limit.token_budget,
                "current_tokens": ws_limit.current_tokens,
                "estimated_cost_usd": estimated_cost,
                "hard_limit_action": ws_limit.hard_limit_action,
            },
        }

    # 2. Check per-agent limit if agent_id is provided
    if agent_id:
        agent_stmt = select(AgentSpendLimit).where(
            AgentSpendLimit.agent_id == agent_id,
            AgentSpendLimit.is_active,
        )
        agent_res = await db.execute(agent_stmt)
        ag_limit = agent_res.scalar_one_or_none()

        if ag_limit:
            is_ag_spend_capped = (
                ag_limit.current_spend_usd + estimated_cost
            ) > ag_limit.monthly_budget_usd
            is_ag_tokens_capped = (
                ag_limit.current_tokens + estimated_tokens
            ) > ag_limit.token_budget

            if is_ag_spend_capped or is_ag_tokens_capped:
                return {
                    "allowed": False,
                    "reason": "agent_spend_limit_exceeded",
                    "details": {
                        "agent_monthly_budget_usd": ag_limit.monthly_budget_usd,
                        "agent_current_spend_usd": ag_limit.current_spend_usd,
                        "agent_token_budget": ag_limit.token_budget,
                        "agent_current_tokens": ag_limit.current_tokens,
                    },
                }

    # Check alert threshold
    spend_pct = (ws_limit.current_spend_usd / max(1.0, ws_limit.monthly_budget_usd)) * 100.0
    alert_triggered = spend_pct >= ws_limit.alert_threshold_pct

    return {
        "allowed": True,
        "alert_triggered": alert_triggered,
        "current_spend_usd": ws_limit.current_spend_usd,
        "monthly_budget_usd": ws_limit.monthly_budget_usd,
        "spend_percentage": round(spend_pct, 2),
    }


async def record_spend_transaction(
    workspace_id: uuid.UUID,
    agent_id: uuid.UUID | None,
    task_id: uuid.UUID | None,
    tokens: int,
    model_name: str | None,
    operation: str,
    db: AsyncSession,
) -> SpendLedger:
    """Record consumption into SpendLedger and update current workspace & agent spend totals."""
    cost = calculate_cost_usd(tokens, model_name)

    # 1. Update the totals. The database adds them up, so that messages at the same moment
    # all count.
    await get_or_create_workspace_spend_limit(workspace_id, db)
    totals: list[tuple[Any, Any]] = [
        (WorkspaceSpendLimit, WorkspaceSpendLimit.workspace_id == workspace_id)
    ]
    if agent_id:
        totals.append((AgentSpendLimit, AgentSpendLimit.agent_id == agent_id))
    for limit, condition in totals:
        await db.execute(
            update(limit)
            .where(condition)
            .values(
                current_spend_usd=limit.current_spend_usd + cost,
                current_tokens=limit.current_tokens + tokens,
                updated_at=datetime.now(UTC),
            ),
            execution_options={"synchronize_session": False},
        )

    # 2. Write immutable ledger entry
    ledger = SpendLedger(
        workspace_id=workspace_id,
        agent_id=agent_id,
        task_id=task_id,
        tokens_used=tokens,
        cost_usd=cost,
        model_name=model_name,
        operation=operation,
        created_at=datetime.now(UTC),
    )
    db.add(ledger)
    await db.commit()
    await db.refresh(ledger)
    return ledger
