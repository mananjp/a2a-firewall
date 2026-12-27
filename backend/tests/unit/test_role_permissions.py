"""Which permission each route needs, and what the built-in roles may do."""

from __future__ import annotations

import re

import pytest

from a2a_firewall.api.access import ROUTE_PERMISSIONS, route_permission
from a2a_firewall.core.rbac_manager import (
    ALL_PERMISSIONS,
    STANDARD_ROLES,
    expand,
    grants,
    is_known_permission,
)
from a2a_firewall.main import app

# Anyone can call these without logging in. Think twice before adding one.
PUBLIC_ROUTES = {
    ("GET", "/health"),
    ("GET", "/ready"),
    ("GET", "/scim/v2/ResourceTypes"),
    ("GET", "/scim/v2/Schemas"),
    ("GET", "/scim/v2/ServiceProviderConfig"),
    ("GET", "/v1/auth/oauth/github/url"),
    ("GET", "/v1/billing/config"),
    ("GET", "/v1/demo/bootstrap"),
    ("GET", "/v1/demo/delegation-bootstrap"),
    ("GET", "/v1/network/my-ip"),
    ("GET", "/v1/rbac/permissions"),
    ("GET", "/v1/review/{review_token}/status"),
    ("GET", "/v1/simulation/knowledge"),
    ("GET", "/v1/taxii/"),
    ("GET", "/v1/taxii/api-root"),
    ("GET", "/v1/taxii/discovery"),
    ("POST", "/v1/auth/change-password"),
    ("POST", "/v1/auth/invite"),
    ("POST", "/v1/auth/invite/accept"),
    ("POST", "/v1/auth/login"),
    ("POST", "/v1/auth/oauth/github/callback"),
    ("POST", "/v1/auth/register"),
    ("POST", "/v1/billing/webhook"),
    ("POST", "/v1/identity/verify-card"),
    ("POST", "/v1/workspaces/register"),
}
# These act on the caller's own account, or take an identity provider's token
OTHER_LOGINS = re.compile(r"/v1/(auth|billing)/.*|/scim/v2/Users.*")


def _needs_login(operation: dict) -> bool:
    return any(
        p["in"] == "header" and p["name"].lower() == "authorization"
        for p in operation.get("parameters", [])
    )


ROUTES = {
    (method.upper(), path): _needs_login(operation)
    for path, operations in app.openapi()["paths"].items()
    for method, operation in operations.items()
}
WORKSPACE_ROUTES = sorted(
    route for route, login in ROUTES.items() if login and not OTHER_LOGINS.fullmatch(route[1])
)


def test_only_known_routes_are_public() -> None:
    assert {route for route, login in ROUTES.items() if not login} == PUBLIC_ROUTES
    assert len(WORKSPACE_ROUTES) > 90


@pytest.mark.parametrize(("method", "path"), WORKSPACE_ROUTES)
def test_every_workspace_route_has_a_permission(method: str, path: str) -> None:
    """A new route must be added to ROUTE_PERMISSIONS, or members cannot use it."""
    known, permission = route_permission(method, path.replace("{", "").replace("}", ""))
    assert known, f"Add {method} {path} to _ROUTES in api/access.py"
    if permission is None:
        assert (method, path) == ("GET", "/v1/workspaces/me")
    elif method != "GET":
        reads_only = {"POST /v1/network/test", "POST /v1/delegation/verify"}
        reads_only.add("POST /v1/delegation/check-capability")
        assert not permission.endswith(":read") or f"{method} {path}" in reads_only


def test_unlisted_routes_are_closed() -> None:
    assert route_permission("GET", "/v1/something-new") == (False, None)
    assert route_permission("DELETE", "/v1/workspaces/me") == (False, None)
    assert route_permission("POST", "/v1/review/abc/decide/extra") == (False, None)


def test_every_permission_is_described() -> None:
    used = {p for _, _, p in ROUTE_PERMISSIONS if p}
    used |= {p for role in STANDARD_ROLES.values() for p in role["permissions"] if p != "*"}
    assert used <= set(ALL_PERMISSIONS)


@pytest.mark.parametrize("role", ["viewer", "auditor"])
def test_read_only_roles_cannot_change_anything(role: str) -> None:
    held = STANDARD_ROLES[role]["permissions"]
    assert all(p.endswith((":read", ":export")) for p in held)


def test_full_access_permissions_stay_with_administrators() -> None:
    """These can be turned into any other access, so no lesser role gets them."""
    for role, definition in STANDARD_ROLES.items():
        for powerful in ("members:manage", "scim:manage", "keys:manage"):
            assert grants(definition["permissions"], powerful) == (role == "admin")


def test_wildcards() -> None:
    assert grants(["spend:*"], "spend:manage")
    assert not grants(["spend:*"], "policies:write")
    assert not grants([], "spend:read")
    assert expand(["spend:*"]) == {"spend:read", "spend:manage"}
    assert expand(["*"]) == set(ALL_PERMISSIONS)
    assert is_known_permission("dlp:*")
    assert not is_known_permission("spend:everything")
    assert not is_known_permission("nonsense:*")
