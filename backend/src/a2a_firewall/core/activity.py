"""What the agents of a workspace did in a period, and what was or would have been stopped.

This is what a person needs to judge the agents: who may do what, what they really did,
which findings there were, and what a person approved. It never contains message content.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Callable
from datetime import datetime
from typing import Any

from sqlalchemy import ColumnElement, and_, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from a2a_firewall.core.evidence import workspace_root_public_key_hex
from a2a_firewall.db.models import (
    Agent,
    AgentIdentity,
    AgentPermission,
    AuditLog,
    EvidenceEnvelopeRow,
    ReviewItem,
    Task,
    TelemetryRow,
    Violation,
    Workspace,
)

EXAMPLES_PER_FINDING = 3
_SEVERITY = {"critical": 4, "high": 3, "medium": 2, "low": 1}
_STOPS = ("block", "review")


def _outcome(decision: str, would_decide: str | None) -> str:
    """allowed | blocked | held, or for log-only mode would_block | would_hold."""
    if would_decide in _STOPS:
        return "would_block" if would_decide == "block" else "would_hold"
    return {"block": "blocked", "review": "held"}.get(decision, "allowed")


def _counts() -> dict[str, int]:
    return dict.fromkeys(("allowed", "blocked", "held", "would_block", "would_hold"), 0)


def _iso(moment: datetime | None) -> str | None:
    return moment.isoformat() if moment else None


async def agent_activity(
    db: AsyncSession, ws: Workspace, start: datetime, end: datetime
) -> dict[str, Any]:
    """Everything the agents of ``ws`` did from ``start`` to ``end``, in numbers."""

    def in_period(model: Any) -> ColumnElement[bool]:
        return and_(model.workspace_id == ws.id, model.created_at >= start, model.created_at < end)

    agents = (
        await db.scalars(select(Agent).where(Agent.workspace_id == ws.id).order_by(Agent.name))
    ).all()
    names = {a.id: a.name for a in agents}

    def name_of(agent_id: uuid.UUID | None) -> str:
        return names.get(agent_id, "a removed agent") if agent_id else "a removed agent"

    flows = (
        await db.execute(
            select(
                Task.sender_id,
                Task.receiver_id,
                Task.task_type,
                Task.decision,
                Task.would_decide,
                func.count(),
                func.max(Task.created_at),
            )
            .where(in_period(Task))
            .group_by(
                Task.sender_id, Task.receiver_id, Task.task_type, Task.decision, Task.would_decide
            )
        )
    ).all()

    total = _counts()
    sent: dict[uuid.UUID, dict[str, int]] = defaultdict(_counts)
    received: dict[uuid.UUID, int] = defaultdict(int)
    last_active: dict[uuid.UUID, datetime] = {}
    links: dict[tuple[uuid.UUID, uuid.UUID, str], dict[str, int]] = defaultdict(_counts)
    for sender, receiver, task_type, decision, would_decide, number, latest in flows:
        outcome = _outcome(decision, would_decide)
        total[outcome] += number
        sent[sender][outcome] += number
        received[receiver] += number
        links[sender, receiver, task_type][outcome] += number
        last_active[sender] = max(latest, last_active.get(sender, latest))

    permissions = (
        await db.scalars(select(AgentPermission).where(AgentPermission.workspace_id == ws.id))
    ).all()
    rules = {(p.sender_id, p.receiver_id, p.task_type): bool(p.allowed) for p in permissions}
    signed = set(
        await db.scalars(select(AgentIdentity.agent_id).where(AgentIdentity.workspace_id == ws.id))
    )

    def used(p: AgentPermission) -> int:
        return sum(
            sum(outcomes.values())
            for (sender, receiver, task_type), outcomes in links.items()
            if (sender, receiver) == (p.sender_id, p.receiver_id)
            and p.task_type in (None, task_type)
        )

    def permitted(sender: uuid.UUID, receiver: uuid.UUID, task_type: str) -> bool | None:
        """What the permissions say, the exact task type first. None: nothing is set."""
        return rules.get((sender, receiver, task_type), rules.get((sender, receiver, None)))

    return {
        "workspace": {
            "name": ws.name,
            "enforcement": ws.enforcement,
            "default_deny": bool(ws.default_deny),
            "agents_stopped_at": _iso(ws.agents_stopped_at),
        },
        "period": {"start": start.isoformat(), "end": end.isoformat()},
        "messages": {"total": sum(total.values()), **total},
        "days": await _days(db, in_period(Task)),
        "agents": [
            {
                "id": str(a.id),
                "name": a.name,
                "description": a.description,
                "owner": a.owner,
                "purpose": a.purpose,
                "autonomy": a.autonomy,
                "status": a.status,
                "has_signing_key": a.id in signed,
                "created_at": _iso(a.created_at),
                "sent": sent.get(a.id, _counts()),
                "received": received.get(a.id, 0),
                "last_active": _iso(last_active.get(a.id)),
                "permissions": [
                    {
                        "to": name_of(p.receiver_id),
                        "task_type": p.task_type,
                        "allowed": bool(p.allowed),
                        "used": used(p),
                    }
                    for p in permissions
                    if p.sender_id == a.id
                ],
            }
            for a in agents
        ],
        "links": [
            {
                "from": name_of(sender),
                "to": name_of(receiver),
                "task_type": task_type,
                "permitted": permitted(sender, receiver, task_type),
                **outcomes,
            }
            for (sender, receiver, task_type), outcomes in sorted(
                links.items(), key=lambda link: -sum(link[1].values())
            )
        ],
        "unknown_receivers": await _unknown_receivers(db, in_period(TelemetryRow)),
        "actions": await _actions(db, in_period(Task), name_of),
        "findings": await _findings(db, in_period(Task), name_of),
        "approvals": await _approvals(db, in_period(ReviewItem)),
        "admin_changes": await _admin_changes(db, in_period(AuditLog)),
        "evidence": {
            "records": await db.scalar(
                select(func.count())
                .select_from(EvidenceEnvelopeRow)
                .where(in_period(EvidenceEnvelopeRow))
            ),
            "public_key": workspace_root_public_key_hex(str(ws.id)),
        },
    }


async def _days(db: AsyncSession, in_period: ColumnElement[bool]) -> list[dict[str, Any]]:
    day = func.date(func.timezone("UTC", Task.created_at))
    rows = await db.execute(
        select(day, Task.decision, Task.would_decide, func.count())
        .where(in_period)
        .group_by(day, Task.decision, Task.would_decide)
    )
    days: dict[str, dict[str, int]] = defaultdict(_counts)
    for date, decision, would_decide, number in rows:
        days[date.isoformat()][_outcome(decision, would_decide)] += number
    return [{"date": date, **counts} for date, counts in sorted(days.items())]


async def _unknown_receivers(
    db: AsyncSession, in_period: ColumnElement[bool]
) -> list[dict[str, Any]]:
    """Names that agents wrote to and that are no agent of the workspace. No Task records these."""
    receiver = TelemetryRow.violations[0]["details"]["receiver"].astext
    rows = await db.execute(
        select(receiver, func.count())
        .where(
            in_period, TelemetryRow.violations.contains([{"violation_type": "unknown_receiver"}])
        )
        .group_by(receiver)
        .order_by(func.count().desc())
        .limit(20)
    )
    return [{"receiver": name, "messages": number} for name, number in rows]


async def _actions(
    db: AsyncSession, in_period: ColumnElement[bool], name_of: Callable[[uuid.UUID | None], str]
) -> list[dict[str, Any]]:
    """What agents did to something, such as "transfer" a "payment", and who agreed to it."""
    rows = await db.execute(
        select(
            Task.sender_id,
            Task.action,
            Task.resource_type,
            Task.decision,
            Task.would_decide,
            ReviewItem.status,
            func.count(),
        )
        .outerjoin(ReviewItem, ReviewItem.task_id == Task.id)
        .where(in_period, Task.action.is_not(None))
        .group_by(
            Task.sender_id,
            Task.action,
            Task.resource_type,
            Task.decision,
            Task.would_decide,
            ReviewItem.status,
        )
    )
    actions: dict[tuple[str, str, str | None], dict[str, int]] = defaultdict(
        lambda: {**_counts(), "approved_by_a_person": 0}
    )
    for sender, action, resource, decision, would_decide, status, number in rows:
        counts = actions[name_of(sender), action, resource]
        if status == "approved":
            counts["approved_by_a_person"] += number
        else:
            counts[_outcome(decision, would_decide)] += number
    return [
        {"agent": agent, "action": action, "resource_type": resource, **counts}
        for (agent, action, resource), counts in sorted(
            actions.items(), key=lambda item: -sum(item[1].values())
        )
    ]


async def _findings(
    db: AsyncSession, in_period: ColumnElement[bool], name_of: Callable[[uuid.UUID | None], str]
) -> list[dict[str, Any]]:
    """What was found, the worst first, with the latest messages it was found in."""
    rows = await db.execute(
        select(
            Violation.violation_type,
            Task.decision,
            Task.would_decide,
            func.count(Task.id.distinct()),
            func.array_agg(Violation.severity.distinct()),
            func.array_agg(Task.sender_id.distinct()),
            func.min(Task.created_at),
            func.max(Task.created_at),
        )
        .join(Task, Task.id == Violation.task_id)
        .where(in_period)
        .group_by(Violation.violation_type, Task.decision, Task.would_decide)
    )
    found: dict[str, dict[str, Any]] = {}
    for kind, decision, would_decide, number, severities, senders, first, last in rows:
        one = found.setdefault(
            kind,
            {
                "type": kind,
                "severity": "low",
                "messages": 0,
                **_counts(),
                "agents": set(),
                "first": first,
                "last": last,
                "examples": [],
            },
        )
        one["severity"] = max(one["severity"], *severities, key=lambda s: _SEVERITY.get(s, 0))
        one["messages"] += number
        one[_outcome(decision, would_decide)] += number
        one["agents"] |= {name_of(sender) for sender in senders}
        one["first"], one["last"] = min(one["first"], first), max(one["last"], last)

    latest = (
        select(
            Violation.violation_type,
            Task.id,
            Task.sender_id,
            Task.receiver_id,
            Task.task_type,
            Task.decision,
            Task.would_decide,
            Task.created_at,
            func.dense_rank()
            .over(
                partition_by=Violation.violation_type,
                order_by=(Task.created_at.desc(), Task.id),
            )
            .label("place"),
        )
        .join(Task, Task.id == Violation.task_id)
        .where(in_period)
        .subquery()
    )
    examples = await db.execute(
        select(latest, EvidenceEnvelopeRow.decision_id)
        .outerjoin(EvidenceEnvelopeRow, EvidenceEnvelopeRow.task_id == latest.c.id)
        .distinct()
        .where(latest.c.place <= EXAMPLES_PER_FINDING)
        .order_by(latest.c.place)
    )
    for row in examples:
        found[row.violation_type]["examples"].append(
            {
                "task_id": str(row.id),
                # None: refused before the checks, such as by the rate limit
                "evidence_id": row.decision_id,
                "from": name_of(row.sender_id),
                "to": name_of(row.receiver_id),
                "task_type": row.task_type,
                "outcome": _outcome(row.decision, row.would_decide),
                "at": row.created_at.isoformat(),
            }
        )
    return [
        {
            **one,
            "agents": sorted(one["agents"]),
            "first": one["first"].isoformat(),
            "last": one["last"].isoformat(),
        }
        for one in sorted(
            found.values(), key=lambda f: (-_SEVERITY.get(f["severity"], 0), -f["messages"])
        )
    ]


async def _approvals(db: AsyncSession, in_period: ColumnElement[bool]) -> dict[str, Any]:
    waited = func.extract("epoch", ReviewItem.decided_at - ReviewItem.created_at)
    rows = await db.execute(
        select(ReviewItem.status, ReviewItem.decided_by, func.count(), func.avg(waited))
        .where(in_period)
        .group_by(ReviewItem.status, ReviewItem.decided_by)
    )
    result: dict[str, Any] = {"held": 0, "approved": 0, "rejected": 0, "pending": 0, "people": []}
    for status, person, number, seconds in rows:
        result["held"] += number
        result[status] = result.get(status, 0) + number
        if person:
            result["people"].append(
                {
                    "name": person,
                    "decision": status,
                    "messages": number,
                    "average_wait_seconds": round(float(seconds or 0)),
                }
            )
    return result


async def _admin_changes(db: AsyncSession, in_period: ColumnElement[bool]) -> list[dict[str, Any]]:
    rows = await db.execute(
        select(AuditLog.action, func.count(), func.count(AuditLog.actor_email.distinct()))
        .where(in_period, AuditLog.action != "auth.signed_in")
        .group_by(AuditLog.action)
        .order_by(func.count().desc())
    )
    return [{"action": action, "count": count, "people": people} for action, count, people in rows]
