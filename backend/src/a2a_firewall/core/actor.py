"""The person or key behind the current request, and where it came from."""

from __future__ import annotations

import uuid
from contextvars import ContextVar
from dataclasses import dataclass

ALL = frozenset({"*"})


@dataclass(frozen=True)
class Actor:
    name: str  # an email, or what the credential is called
    kind: str  # user | workspace_key | api_key | agent | scim | system
    account_id: uuid.UUID | None = None
    role: str = "owner"
    permissions: frozenset[str] = ALL


# The firewall itself, when it acts without being asked
FIREWALL = Actor("A2A Firewall", "system", role="none", permissions=frozenset())

_current: ContextVar[Actor | None] = ContextVar("current_actor", default=None)
_client_ip: ContextVar[str | None] = ContextVar("client_ip", default=None)


def set_actor(actor: Actor) -> None:
    _current.set(actor)


def get_actor() -> Actor:
    """Who sent the current request. Set by the workspace dependencies."""
    return _current.get() or Actor("system", "system", role="none", permissions=frozenset())


def set_client_ip(ip: str) -> None:
    _client_ip.set(ip)


def get_client_ip() -> str | None:
    """The address the current request came from. Set by the middleware."""
    return _client_ip.get()
