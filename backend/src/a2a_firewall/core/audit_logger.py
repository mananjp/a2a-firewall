"""The audit log: who changed what, when, and from where."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from a2a_firewall.core.actor import Actor, get_actor, get_client_ip
from a2a_firewall.core.config import is_demo_email
from a2a_firewall.db.models import AuditLog, Workspace


def add_audit_entry(
    db: AsyncSession,
    ws: Workspace,
    action: str,
    entity_type: str,
    entity_id: object = None,
    description: str | None = None,
    diff: dict[str, Any] | None = None,
    actor: Actor | None = None,
) -> None:
    """Record a change in the current transaction. Call it before the commit.

    The change and its record are then saved together or not at all. Without an
    explicit actor, the entry is credited to whoever sent the request. Entries
    can be exported, so never put a key, password or personal data in one.
    """
    actor = actor or get_actor()
    # The demo workspaces are public: visitors must not see each other's address
    has_address = actor.kind != "system" and not is_demo_email(ws.admin_email)
    db.add(
        AuditLog(
            workspace_id=ws.id,
            actor_id=str(actor.account_id) if actor.account_id else None,
            actor_email=actor.name,
            actor_type=actor.kind,
            action=action,
            entity_type=entity_type,
            entity_id=None if entity_id is None else str(entity_id),
            description=description,
            diff=diff or {},
            ip_address=get_client_ip() if has_address else None,
            created_at=datetime.now(UTC),
        )
    )


def changes(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """Only the fields that differ, as {"before": ..., "after": ...}. Empty if none do."""
    fields = [name for name in after if before.get(name) != after[name]]
    if not fields:
        return {}
    return {
        "before": {name: before.get(name) for name in fields},
        "after": {name: after[name] for name in fields},
    }
