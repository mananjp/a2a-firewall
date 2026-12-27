"""The person or key behind the current request."""

from __future__ import annotations

import uuid
from contextvars import ContextVar
from dataclasses import dataclass

ALL = frozenset({"*"})


@dataclass(frozen=True)
class Actor:
    name: str  # an email, or what the credential is called
    kind: str  # user | workspace_key | api_key | agent | system
    account_id: uuid.UUID | None = None
    role: str = "owner"
    permissions: frozenset[str] = ALL


_current: ContextVar[Actor | None] = ContextVar("current_actor", default=None)


def set_actor(actor: Actor) -> None:
    _current.set(actor)


def get_actor() -> Actor:
    """Who sent the current request. Set by the workspace dependencies."""
    return _current.get() or Actor("system", "system", role="none", permissions=frozenset())
