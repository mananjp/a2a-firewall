"""Data retention.

Removes what is older than a workspace's retention windows and blanks the content
of older messages, wherever it is quoted. Violations, alerts and the audit log always
keep their minimum period, so a message that such a violation refers to keeps its record,
without the content, until the violation expires as well.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import ColumnElement, and_, delete, exists, func, or_, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from a2a_firewall.core.actor import FIREWALL, Actor
from a2a_firewall.core.audit_logger import add_audit_entry
from a2a_firewall.core.vault import delete_expired_tokens
from a2a_firewall.db.database import AsyncSessionLocal
from a2a_firewall.db.models import (
    AuditLog,
    DataRetentionPolicy,
    ReviewItem,
    SOCAlert,
    STIXObject,
    Task,
    TelemetryRow,
    TraceEvent,
    Violation,
    WorkflowInstance,
    Workspace,
)

logger = logging.getLogger(__name__)

# Minimum compliance retention limits (days) to prevent accidental data destruction
MINIMUM_COMPLIANCE_DAYS = {
    "audit_logs": 365,  # 1 year minimum for financial & security audits (RBI/SOC2)
    "violations": 90,
    "soc_alerts": 90,
}

# What the details of a finding can quote from the message
_QUOTING_DETAILS = [
    "account",
    "amount",
    "beneficiary",
    "declared_intent",
    "decoded_sample",
    "matched_text_redacted",
    "message",
    "probed_canary",
    "rationale",
    "resource_id",
]
# Other tables that quote a message: how to blank it, and which rows still need that
_QUOTES = {
    "violations": ("details = details - CAST(:quoting AS text[])", "details ?| :quoting"),
    "soc_alerts": (
        "details = details - CAST(:quoting AS text[]), "
        "description = CASE WHEN details ? 'hint' THEN description END",
        "details ?| :quoting",
    ),
    "telemetry_events": (
        "payload_snapshot = NULL, groq_rationale = NULL, violations = "
        "(SELECT coalesce(jsonb_agg(v - 'details'), '[]') FROM jsonb_array_elements(violations) v)",
        "payload_snapshot IS NOT NULL OR groq_rationale IS NOT NULL "
        "OR jsonb_path_exists(violations, '$[*].details')",
    ),
    "trace_events": (
        "attributes = attributes - 'rationale_excerpt'",
        "attributes ? 'rationale_excerpt'",
    ),
    "stix_objects": (
        "stix_data = stix_data - 'x_a2a_payload_preview'",
        "stix_data ? 'x_a2a_payload_preview'",
    ),
}


async def get_or_create_retention_policy(
    workspace_id: uuid.UUID, db: AsyncSession
) -> DataRetentionPolicy:
    """Retrieve or initialize default retention policy for a workspace."""
    stmt = select(DataRetentionPolicy).where(DataRetentionPolicy.workspace_id == workspace_id)
    res = await db.execute(stmt)
    policy = res.scalar_one_or_none()

    if policy is None:
        policy = DataRetentionPolicy(
            workspace_id=workspace_id,
            task_payload_days=30,
            telemetry_days=90,
            violations_days=180,
            soc_alerts_days=180,
            audit_log_days=365,
            auto_purge_enabled=False,
            scrub_pii_after_days=14,
            last_purged_at=None,
        )
        db.add(policy)
        await db.commit()
        await db.refresh(policy)

    return policy


@dataclass(frozen=True)
class _Expired:
    """What is older than each retention window: the dates, and the matching rows."""

    before: dict[str, datetime]
    rows: dict[str, tuple[Any, ColumnElement[bool]]]
    to_blank: ColumnElement[bool]


def _expired(workspace_id: uuid.UUID, policy: DataRetentionPolicy) -> _Expired:
    now = datetime.now(UTC)
    floor = MINIMUM_COMPLIANCE_DAYS
    before = {
        name: now - timedelta(days=days)
        for name, days in {
            "tasks": max(1, policy.task_payload_days),
            "telemetry": max(1, policy.telemetry_days),
            "violations": max(floor["violations"], policy.violations_days),
            "soc_alerts": max(floor["soc_alerts"], policy.soc_alerts_days),
            "audit_logs": max(floor["audit_logs"], policy.audit_log_days),
            "content": max(1, policy.scrub_pii_after_days),
        }.items()
    }

    def older(model: Any, name: str) -> ColumnElement[bool]:
        return and_(model.workspace_id == workspace_id, model.created_at < before[name])

    still_needed = exists().where(
        Violation.task_id == Task.id, Violation.created_at >= before["violations"]
    )
    return _Expired(
        before=before,
        rows={
            "telemetry": (TelemetryRow, older(TelemetryRow, "telemetry")),
            "violations": (Violation, older(Violation, "violations")),
            "threat_objects": (  # made from violations; those from feeds stay
                STIXObject,
                and_(older(STIXObject, "violations"), STIXObject.source == "firewall-inspection"),
            ),
            "soc_alerts": (SOCAlert, older(SOCAlert, "soc_alerts")),
            "audit_logs": (AuditLog, older(AuditLog, "audit_logs")),
            "tasks": (Task, and_(older(Task, "tasks"), ~still_needed)),
        },
        # Blanked rows have size 0. The content cannot tell: a sender could fake a marker.
        to_blank=and_(older(Task, "content"), Task.payload_size_bytes > 0),
    )


async def calculate_retention_candidates(
    workspace_id: uuid.UUID,
    policy: DataRetentionPolicy,
    db: AsyncSession,
) -> dict[str, Any]:
    """Count what a clean-up would remove or blank right now."""
    expired = _expired(workspace_id, policy)

    async def count(model: Any, condition: ColumnElement[bool]) -> int:
        return await db.scalar(select(func.count(model.id)).where(condition)) or 0

    rows = {name: await count(*what) for name, what in expired.rows.items()}
    _, gone = expired.rows["tasks"]
    return {
        "cutoffs": {
            "task_payload_before": expired.before["tasks"].isoformat(),
            "telemetry_before": expired.before["telemetry"].isoformat(),
            "violations_before": expired.before["violations"].isoformat(),
            "soc_alerts_before": expired.before["soc_alerts"].isoformat(),
            "audit_logs_before": expired.before["audit_logs"].isoformat(),
            "pii_scrub_before": expired.before["content"].isoformat(),
        },
        "candidates": {
            **{f"expired_{name}": number for name, number in rows.items()},
            "pii_scrub_eligible_tasks": await count(Task, and_(expired.to_blank, ~gone)),
        },
        "total_records_eligible": sum(rows.values()),
    }


async def execute_retention_purge(
    workspace_id: uuid.UUID,
    dry_run: bool,
    db: AsyncSession,
) -> dict[str, Any]:
    """Purge old records and blank old content. The caller records it and commits."""
    policy = await get_or_create_retention_policy(workspace_id, db)

    if dry_run:
        return {
            "dry_run": True,
            "workspace_id": str(workspace_id),
            "summary": await calculate_retention_candidates(workspace_id, policy, db),
            "purged_records": 0,
            "scrubbed_records": 0,
        }

    expired = _expired(workspace_id, policy)
    now = datetime.now(UTC)
    removed: dict[str, int] = {}

    async def remove(name: str) -> None:
        model, condition = expired.rows[name]
        done = await db.execute(delete(model).where(condition))
        removed[f"{name}_purged"] = done.rowcount or 0

    for name in ("telemetry", "violations", "threat_objects", "soc_alerts", "audit_logs"):
        await remove(name)

    # What refers to a task goes before the task itself
    gone = select(Task.id).where(expired.rows["tasks"][1]).correlate(None)
    await db.execute(
        delete(TraceEvent).where(
            TraceEvent.workspace_id == workspace_id,
            or_(TraceEvent.created_at < expired.before["telemetry"], TraceEvent.task_id.in_(gone)),
        )
    )
    await db.execute(delete(ReviewItem).where(ReviewItem.task_id.in_(gone)))
    await db.execute(
        update(Task).where(Task.parent_task_id.in_(gone)).values(parent_task_id=None),
        execution_options={"synchronize_session": False},
    )
    await remove("tasks")

    blanked = await db.execute(
        update(Task)
        .where(expired.to_blank)
        .values(
            payload={"_redacted": True, "_scrubbed_at": now.isoformat()},
            payload_size_bytes=0,
            resource_id=None,
            declared_intent=None,
            groq_rationale=None,
        ),
        execution_options={"synchronize_session": False},
    )
    for table, (change, needed) in _QUOTES.items():
        old = "workspace_id = :id AND created_at < :before"
        await db.execute(
            text(f"UPDATE {table} SET {change} WHERE {old} AND ({needed})"),
            {
                "id": workspace_id,
                "before": expired.before["content"],
                "quoting": _QUOTING_DETAILS,
            },
        )
    # A quarantine lasts until someone releases it
    await db.execute(
        delete(WorkflowInstance).where(
            WorkflowInstance.workspace_id == workspace_id,
            ~WorkflowInstance.quarantined,
            WorkflowInstance.updated_at < expired.before["tasks"],
            ~exists().where(
                Task.workspace_id == workspace_id,
                Task.root_task_id == WorkflowInstance.root_task_id,
            ),
        )
    )

    policy.last_purged_at = now
    return {
        "dry_run": False,
        "workspace_id": str(workspace_id),
        "executed_at": now.isoformat(),
        "purged_records": sum(removed.values()),
        "scrubbed_records": blanked.rowcount or 0,
        "breakdown": {**removed, "payloads_blanked": blanked.rowcount or 0},
    }


def record_purge(
    db: AsyncSession, workspace: Workspace, result: dict[str, Any], actor: Actor | None = None
) -> None:
    """Put a finished clean-up in the audit log."""
    add_audit_entry(
        db,
        workspace,
        "retention.purge_executed",
        "retention",
        description=(
            f"Executed data retention purge: {result['purged_records']} records removed, "
            f"content of {result['scrubbed_records']} messages blanked"
        ),
        diff=result["breakdown"],
        actor=actor,
    )


# ---------------------------------------------------------------------------
# Daily clean-up, for workspaces that switched it on
# ---------------------------------------------------------------------------

FIRST_CHECK_AFTER = timedelta(minutes=5)
CHECK_EVERY = timedelta(hours=1)


async def purge_due_workspaces() -> int:
    """Clean up every workspace that switched it on and was not cleaned up today."""
    due = and_(
        DataRetentionPolicy.auto_purge_enabled,
        or_(
            DataRetentionPolicy.last_purged_at.is_(None),
            DataRetentionPolicy.last_purged_at < datetime.now(UTC) - timedelta(days=1),
        ),
    )
    async with AsyncSessionLocal() as db:
        await delete_expired_tokens(db)  # in every workspace
        workspace_ids = (
            await db.scalars(select(DataRetentionPolicy.workspace_id).where(due))
        ).all()
        await db.commit()
    done = 0
    for workspace_id in workspace_ids:
        try:
            async with AsyncSessionLocal() as db:
                # Another server may be at it; whoever gets the lock does the work
                mine = await db.scalar(
                    select(DataRetentionPolicy.id)
                    .where(DataRetentionPolicy.workspace_id == workspace_id, due)
                    .with_for_update(skip_locked=True)
                )
                workspace = await db.get(Workspace, workspace_id) if mine else None
                if workspace is None:
                    continue
                result = await execute_retention_purge(workspace_id, dry_run=False, db=db)
                record_purge(db, workspace, result, actor=FIREWALL)
                await db.commit()
                done += 1
        except Exception:
            logger.exception("Daily clean-up failed for workspace %s", workspace_id)
    return done


async def run_daily_cleanup() -> None:
    """Runs next to the API for as long as the server is up."""
    await asyncio.sleep(FIRST_CHECK_AFTER.total_seconds())
    while True:
        try:
            await purge_due_workspaces()
        except Exception:
            logger.exception("Could not look up which workspaces need a clean-up")
        await asyncio.sleep(CHECK_EVERY.total_seconds())
