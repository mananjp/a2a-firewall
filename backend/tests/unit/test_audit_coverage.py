"""Every route that changes something records it in the audit log, or has a reason not to."""

from __future__ import annotations

import inspect
import uuid
from collections.abc import Callable, Iterator
from types import CodeType
from typing import Any
from unittest.mock import MagicMock

import pytest
from fastapi.routing import iter_route_contexts

from a2a_firewall.core.actor import FIREWALL, Actor, set_client_ip
from a2a_firewall.core.audit_logger import add_audit_entry, changes
from a2a_firewall.db.models import Workspace
from a2a_firewall.main import app

# Routes that are deliberately not in the audit log. Think twice before adding one.
NOT_RECORDED = {
    ("POST", "/v1/auth/invite"): "only shows an invitation",
    ("POST", "/v1/billing/subscribe"): "the plan changes when the payment is confirmed",
    ("POST", "/v1/delegation/attenuate"): "changes nothing: narrows a token the caller holds",
    ("POST", "/v1/delegation/check-capability"): "changes nothing",
    ("POST", "/v1/delegation/verify"): "changes nothing",
    ("POST", "/v1/dlp/classify"): "changes nothing",
    ("POST", "/v1/dlp/inspect"): "changes nothing",
    ("POST", "/v1/dlp/tokenize"): "agent traffic; restoring the values is recorded",
    ("POST", "/v1/firewall/inspect"): "agent traffic, kept as a task with its evidence",
    ("POST", "/v1/firewall/inspect-response"): "agent traffic, kept with its task",
    ("POST", "/v1/identity/verify-card"): "changes nothing",
    ("POST", "/v1/memory/inspect"): "agent traffic, kept in the memory inspection log",
    ("POST", "/v1/memory/inspect-query"): "agent traffic, kept in the memory inspection log",
    ("POST", "/v1/memory/search"): "changes nothing",
    ("POST", "/v1/memory/store"): "agent traffic, kept in the memory inspection log",
    ("POST", "/v1/network/test"): "changes nothing: tries an address against the rules",
    ("POST", "/v1/settings/llm/test"): "changes nothing: tries the provider",
}


def _names(code: CodeType) -> Iterator[str]:
    yield from code.co_names
    for const in code.co_consts:
        if isinstance(const, CodeType):
            yield from _names(const)


def _records(function: Callable[..., Any], seen: set[Any] | None = None) -> bool:
    """Whether a function, or any of ours that it calls, adds an audit entry."""
    seen = seen if seen is not None else set()
    seen.add(function)
    for name in _names(function.__code__):
        target = function.__globals__.get(name)
        if target is add_audit_entry:
            return True
        if (
            inspect.isfunction(target)
            and target.__module__.startswith("a2a_firewall")
            and target not in seen
            and _records(target, seen)
        ):
            return True
    return False


CHANGING_ROUTES = {
    (method, route.path): route.endpoint
    for route in iter_route_contexts(app.routes)
    for method in (route.methods or set()) - {"GET", "HEAD", "OPTIONS"}
}


def test_the_list_of_exceptions_has_no_leftovers() -> None:
    assert len(CHANGING_ROUTES) > 60
    assert set(NOT_RECORDED) <= set(CHANGING_ROUTES)


@pytest.mark.parametrize(("method", "path"), sorted(CHANGING_ROUTES))
def test_every_change_is_recorded(method: str, path: str) -> None:
    if (method, path) in NOT_RECORDED:
        assert "changes nothing" not in NOT_RECORDED[method, path] or not _records(
            CHANGING_ROUTES[method, path]
        )
        return
    assert _records(CHANGING_ROUTES[method, path]), (
        f"{method} {path} must call add_audit_entry before it commits, "
        "or be listed in NOT_RECORDED with a reason"
    )


def _workspace(email: str = "owner@example.com") -> Workspace:
    return Workspace(id=uuid.uuid4(), name="Test", admin_email=email, api_key_hash="x")


def _entry(ws: Workspace, actor: Actor) -> Any:
    db = MagicMock()
    add_audit_entry(db, ws, "agent.suspended", "agent", uuid.uuid4(), "Suspended", actor=actor)
    db.commit.assert_not_called()  # the caller commits the change and its record together
    db.add.assert_called_once()
    return db.add.call_args.args[0]


def test_an_entry_says_who_and_from_where() -> None:
    set_client_ip("203.0.113.9")
    person = Actor("ana@example.com", "user", uuid.uuid4())
    entry = _entry(_workspace(), person)
    assert (entry.actor_email, entry.actor_type) == ("ana@example.com", "user")
    assert entry.actor_id == str(person.account_id)
    assert entry.ip_address == "203.0.113.9"


def test_addresses_stay_private_in_the_public_demo_and_for_automatic_actions() -> None:
    set_client_ip("203.0.113.9")
    assert _entry(_workspace("admin@a2afirewall.dev"), Actor("x", "user")).ip_address is None
    assert _entry(_workspace(), FIREWALL).ip_address is None


def test_only_fields_that_changed_are_kept() -> None:
    assert changes({"a": 1, "b": 2}, {"a": 1, "b": 3}) == {"before": {"b": 2}, "after": {"b": 3}}
    assert changes({}, {"a": None, "b": 2}) == {"before": {"b": None}, "after": {"b": 2}}
    assert changes({"a": 1}, {"a": 1}) == {}
