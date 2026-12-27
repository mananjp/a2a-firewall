"""Roles, invites and review records, exercised over HTTP against a real database.

They need TEST_DATABASE_URL + TEST_BACKEND_URL and auto-skip without them.
"""

from __future__ import annotations

import os
import uuid
from collections.abc import Iterator
from typing import Any

import httpx
import pytest

BACKEND_URL = os.environ.get("TEST_BACKEND_URL", "")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not (BACKEND_URL and os.environ.get("TEST_DATABASE_URL")),
        reason="TEST_BACKEND_URL / TEST_DATABASE_URL not set",
    ),
]

Headers = dict[str, str]
NOWHERE = "00000000-0000-0000-0000-000000000000"


@pytest.fixture
def http() -> Iterator[httpx.Client]:
    with httpx.Client(base_url=BACKEND_URL, timeout=20.0) as c:
        yield c


def _email(name: str) -> str:
    return f"{name}-{uuid.uuid4().hex}@example.com"


def _bearer(token: str) -> Headers:
    return {"Authorization": f"Bearer {token}"}


def _session(body: dict[str, Any]) -> Headers:
    """What the dashboard sends for someone who only has a session."""
    return {**_bearer(body["session_token"]), "X-Session-Token": body["session_token"]}


class Team:
    """A workspace, its owner, and helpers to bring people in."""

    def __init__(self, http: httpx.Client) -> None:
        self.http = http
        self.owner_email = _email("owner")
        r = http.post(
            "/v1/auth/register",
            json={
                "email": self.owner_email,
                "password": "owner-password",
                "workspace_name": "Acme",
            },
        )
        r.raise_for_status()
        body = r.json()
        self.id = body["workspace_id"]
        self.key = _bearer(body["api_key"])
        # The dashboard sends the owner's key and session together
        self.owner = {**self.key, "X-Session-Token": body["session_token"]}
        self.owner_session = _session(body)

    def invite(self, role: str = "viewer", **extra: Any) -> httpx.Response:
        by = extra.pop("by", self.owner)
        body = {"email": _email(role.replace(" ", "")), "name": role, "role": role, **extra}
        return self.http.post("/v1/rbac/members", headers=by, json=body)

    def accept(self, token: str, password: str = "member-password") -> httpx.Response:
        return self.http.post("/v1/auth/invite/accept", json={"token": token, "password": password})

    def join(self, role: str = "viewer", **extra: Any) -> tuple[Headers, dict[str, Any]]:
        invited = self.invite(role, **extra)
        invited.raise_for_status()
        joined = self.accept(invited.json()["invite_token"])
        joined.raise_for_status()
        return _session(joined.json()), invited.json()

    def members(self) -> dict[str, dict[str, Any]]:
        r = self.http.get("/v1/rbac/members", headers=self.owner)
        r.raise_for_status()
        return {m["email"]: m for m in r.json()}

    def held_message(self) -> str:
        """Make the firewall hold a message for review and return its token."""
        agents = {}
        for name in ("sender", "receiver"):
            r = self.http.post("/v1/agents", headers=self.owner, json={"name": name})
            r.raise_for_status()
            agents[name] = r.json()
        self.http.patch(
            "/v1/workspaces/me", headers=self.owner, json={"default_deny": False}
        ).raise_for_status()
        self.http.post(
            "/v1/policies",
            headers=self.owner,
            json={"priority": 1, "name": "needs-human", "action": "review"},
        ).raise_for_status()
        r = self.http.post(
            "/v1/firewall/inspect",
            headers=_bearer(agents["sender"]["api_key"]),
            json={
                "task_id": str(uuid.uuid4()),
                "receiver_agent_id": agents["receiver"]["agent_id"],
                "task_type": "research",
                "payload": {"query": "hello"},
            },
        )
        r.raise_for_status()
        assert r.json()["decision"] == "review"
        return r.json()["review_token"]


@pytest.fixture
def team(http: httpx.Client) -> Team:
    return Team(http)


def _denied_by_role(r: httpx.Response) -> bool:
    return r.status_code == 403 and "Your role does not allow this" in r.text


# --- What each role can do ---------------------------------------------------

# (method, path, roles that may use it). Admins and the owner may use all of them.
ACCESS = [
    (
        "GET",
        "/v1/workspaces/me",
        {"security_admin", "soc_analyst", "auditor", "developer", "viewer"},
    ),
    ("PATCH", "/v1/workspaces/me", {"security_admin"}),
    ("GET", "/v1/agents", {"security_admin", "soc_analyst", "auditor", "developer", "viewer"}),
    ("POST", "/v1/agents", {"security_admin", "developer"}),
    ("POST", f"/v1/agents/{NOWHERE}/rotate-key", {"security_admin", "developer"}),
    ("POST", "/v1/firewall/inspect", {"security_admin", "developer"}),
    ("POST", "/v1/demo/run", {"security_admin", "developer"}),
    ("POST", "/v1/policies", {"security_admin"}),
    ("DELETE", f"/v1/policies/{NOWHERE}", {"security_admin"}),
    ("GET", "/v1/review", {"security_admin", "soc_analyst", "auditor"}),
    ("POST", "/v1/review/none/decide", {"security_admin", "soc_analyst"}),
    ("GET", "/v1/audit/logs/export", {"security_admin", "auditor"}),
    ("POST", "/v1/compliance/apply", {"security_admin"}),
    ("PATCH", "/v1/spend/workspace", set()),
    ("POST", "/v1/retention/purge", {"security_admin"}),
    ("POST", "/v1/network/ip-allowlist", {"security_admin"}),
    ("GET", "/v1/rbac/members", {"security_admin", "auditor", "viewer"}),
    ("POST", "/v1/rbac/members", set()),
    ("POST", "/scim/v2/tokens", set()),
    ("GET", "/v1/api-keys", set()),
    ("POST", "/v1/api-keys", set()),
    ("GET", "/v1/settings/llm", set()),
    ("POST", "/v1/dlp/detokenize", {"security_admin"}),
]


@pytest.mark.parametrize(
    "role", ["admin", "security_admin", "soc_analyst", "auditor", "developer", "viewer"]
)
def test_role_limits_are_enforced(team: Team, role: str) -> None:
    member, _ = team.join(role)
    wrong = []
    for method, path, allowed in ACCESS:
        # An empty body is enough: the role is checked before the body is.
        r = team.http.request(method, path, headers=member, json={})
        if _denied_by_role(r) == (role == "admin" or role in allowed):
            wrong.append((method, path, r.status_code, r.text[:80]))
        assert r.status_code not in (401, 500), (method, path, r.text[:200])
    assert not wrong


def test_owner_keeps_full_access_with_key_or_session(team: Team) -> None:
    for login in (team.key, team.owner, team.owner_session):
        for method, path, _ in ACCESS:
            r = team.http.request(method, path, headers=login, json={})
            assert r.status_code not in (401, 403, 500), (method, path, r.status_code, r.text[:200])


def test_extra_permissions_and_custom_roles(team: Team) -> None:
    spender, _ = team.join("viewer", permissions=["spend:manage"])
    assert not _denied_by_role(team.http.patch("/v1/spend/workspace", headers=spender, json={}))
    assert _denied_by_role(team.http.post("/v1/policies", headers=spender, json={}))

    role = {"name": "Risk Officer", "permissions": ["review:read", "review:decide"]}
    assert team.http.post("/v1/rbac/roles", headers=team.owner, json=role).status_code == 200
    officer, _ = team.join("Risk Officer")
    assert team.http.get("/v1/review", headers=officer).status_code == 200
    assert _denied_by_role(team.http.get("/v1/agents", headers=officer))

    assert team.http.post("/v1/rbac/roles", headers=team.owner, json=role).status_code == 409
    for name in ("admin", "Owner", " "):
        r = team.http.post(
            "/v1/rbac/roles", headers=team.owner, json={"name": name, "permissions": []}
        )
        assert r.status_code == 400
    assert team.invite("no-such-role").status_code == 400
    assert team.invite("viewer", permissions=["spend:everything"]).status_code == 400


def test_member_cannot_reach_other_workspaces(http: httpx.Client, team: Team) -> None:
    member, _ = team.join("admin")
    other = Team(http)
    r = http.get("/v1/workspaces/me", headers={**member, "X-Workspace-Id": other.id})
    assert r.status_code == 403
    r = http.get("/v1/workspaces/me", headers={**member, "X-Workspace-Id": team.id})
    assert r.json()["id"] == team.id
    assert r.json()["access"]["role"] == "admin"


# --- Nobody can raise their own access ---------------------------------------


def test_member_manager_cannot_hand_out_more_than_they_have(team: Team) -> None:
    held = ["members:read", "members:manage", "spend:read"]
    lead, lead_info = team.join("viewer", permissions=held)
    _, admin_info = team.join("admin")
    _, viewer_info = team.join("viewer")

    for role, extra in (("admin", []), ("security_admin", []), ("viewer", ["*"])):
        r = team.invite(role, permissions=extra, by=lead)
        assert r.status_code == 403, (role, extra)
    r = team.http.post(
        "/v1/rbac/roles", headers=lead, json={"name": "sneaky", "permissions": ["keys:manage"]}
    )
    assert r.status_code == 403
    assert team.invite("viewer", by=lead).status_code == 200

    def patch(member_id: str, **body: Any) -> int:
        return team.http.patch(f"/v1/rbac/members/{member_id}", headers=lead, json=body).status_code

    assert patch(viewer_info["id"], role="admin") == 403
    assert patch(viewer_info["id"], permissions=["policies:write"]) == 403
    assert patch(viewer_info["id"], permissions=["spend:read"]) == 200
    assert patch(admin_info["id"], is_active=False) == 403
    assert patch(lead_info["id"], role="viewer") == 409
    for path in (f"/v1/rbac/members/{admin_info['id']}/invite",):
        assert team.http.post(path, headers=lead).status_code == 403
    r = team.http.delete(f"/v1/rbac/members/{admin_info['id']}", headers=lead)
    assert r.status_code == 403


def test_owner_cannot_be_locked_out(team: Team) -> None:
    admin, _ = team.join("admin")
    owner_row = team.members()[team.owner_email]
    assert owner_row["is_owner"] is True
    url = f"/v1/rbac/members/{owner_row['id']}"

    for login in (admin, team.owner):
        assert team.http.delete(url, headers=login).status_code == 409
        r = team.http.patch(url, headers=login, json={"role": "viewer", "is_active": False})
        assert r.status_code == 409
    # Not even an identity provider can turn the owner off
    r = team.http.patch(
        f"/scim/v2/Users/{owner_row['id']}",
        headers=team.key,
        json={"Operations": [{"op": "replace", "path": "active", "value": False}]},
    )
    assert r.status_code == 200
    r = team.http.post("/v1/api-keys", headers=team.owner_session, json={"name": "k"})
    assert r.status_code == 200


# --- Joining and leaving -----------------------------------------------------


def test_invite_is_single_use_and_replaceable(team: Team) -> None:
    invited = team.invite("developer").json()
    first = invited["invite_token"]
    r = team.http.post("/v1/auth/invite", json={"token": first})
    assert r.json()["workspace_name"] == "Acme"
    assert r.json()["role"] == "developer"
    assert r.json()["has_account"] is False
    assert team.members()[invited["email"]]["status"] == "invited"

    r = team.http.post(f"/v1/rbac/members/{invited['id']}/invite", headers=team.owner)
    second = r.json()["invite_token"]
    assert team.accept(first).status_code == 404
    assert team.accept(second, password="short").status_code == 422
    assert team.accept(second).status_code == 200
    assert team.accept(second).status_code == 404
    assert team.members()[invited["email"]]["status"] == "joined"
    r = team.http.post(f"/v1/rbac/members/{invited['id']}/invite", headers=team.owner)
    assert r.status_code == 409


def test_members_sign_in_by_email_and_never_get_the_workspace_key(team: Team) -> None:
    _, info = team.join("viewer")
    login = {"email": info["email"].upper(), "password": "wrong-password"}
    assert team.http.post("/v1/auth/login", json=login).status_code == 401
    r = team.http.post("/v1/auth/login", json={**login, "password": "member-password"})
    assert r.status_code == 200
    assert r.json()["workspace_id"] == team.id
    assert r.json()["api_key"] is None
    # Signing in must not replace the owner's key
    assert team.http.get("/v1/workspaces/me", headers=team.key).status_code == 200
    r = team.http.post(
        "/v1/auth/register", json={"email": info["email"], "password": "another-password"}
    )
    assert r.status_code == 409


def test_being_invited_does_not_let_a_stranger_in(http: httpx.Client, team: Team) -> None:
    """Emails are not verified, so only the invite link proves who was invited."""
    invited = team.invite("admin").json()
    r = http.post(
        "/v1/auth/register", json={"email": invited["email"], "password": "strangers-password"}
    )
    stranger = _session(r.json())
    assert r.json()["workspace_id"] != team.id
    r = http.get("/v1/workspaces/me", headers={**stranger, "X-Workspace-Id": team.id})
    assert r.status_code == 403
    # Whoever has the link still needs that account's password
    assert team.accept(invited["invite_token"], password="not-the-password").status_code == 401


def test_existing_user_joins_and_keeps_their_own_workspace(http: httpx.Client, team: Team) -> None:
    other = Team(http)
    r = http.post(
        "/v1/rbac/members",
        headers=team.owner,
        json={"email": other.owner_email.upper(), "name": "Sam", "role": "viewer"},
    )
    token = r.json()["invite_token"]
    assert http.post("/v1/auth/invite", json={"token": token}).json()["has_account"] is True
    assert team.accept(token, password="wrong-password").status_code == 401
    r = team.accept(token, password="owner-password")
    assert r.status_code == 200
    session = _session(r.json())

    mine = {
        w["id"]: w["role"] for w in http.get("/v1/auth/me", headers=session).json()["workspaces"]
    }
    assert mine == {other.id: "owner", team.id: "viewer"}
    in_team, at_home = ({**session, "X-Workspace-Id": w} for w in (team.id, other.id))
    assert _denied_by_role(http.post("/v1/policies", headers=in_team, json={}))
    assert http.post("/v1/api-keys", headers=at_home, json={"name": "k"}).status_code == 200


@pytest.mark.parametrize("how", ["disabled", "removed", "scim", "scim-text"])
def test_access_ends_at_once(team: Team, how: str) -> None:
    member, info = team.join("admin")
    assert team.http.get("/v1/agents", headers=member).status_code == 200

    url = f"/v1/rbac/members/{info['id']}"
    if how == "disabled":
        r = team.http.patch(url, headers=team.owner, json={"is_active": False})
    elif how == "removed":
        r = team.http.delete(url, headers=team.owner)
    else:
        value = False if how == "scim" else "False"  # Entra ID sends text
        r = team.http.patch(
            f"/scim/v2/Users/{info['id']}",
            headers=team.key,
            json={"Operations": [{"op": "Replace", "path": "active", "value": value}]},
        )
    assert r.status_code == 200

    in_team = {**member, "X-Workspace-Id": team.id}
    assert team.http.get("/v1/agents", headers=in_team).status_code == 403
    assert team.http.get("/v1/agents", headers=member).status_code in (401, 403)
    r = team.http.post(
        "/v1/auth/login", json={"email": info["email"], "password": "member-password"}
    )
    assert r.status_code == 403 if how != "removed" else r.json()["workspace_id"] != team.id


# --- Who approved what -------------------------------------------------------


def test_reviewer_is_recorded(team: Team) -> None:
    analyst, analyst_info = team.join("soc_analyst")
    viewer, _ = team.join("viewer")
    token = team.held_message()
    url = f"/v1/review/{token}/decide"

    [held] = team.http.get("/v1/review", headers=analyst).json()
    assert held["review_token"] == token
    assert held["payload"] == {"query": "hello"}
    assert (held["sender"], held["receiver"], held["policy"]) == (
        "sender",
        "receiver",
        "needs-human",
    )

    assert _denied_by_role(team.http.post(url, headers=viewer, json={"action": "approve"}))
    r = team.http.post(url, headers=analyst, json={"action": "approve", "notes": "known vendor"})
    assert r.status_code == 200
    assert r.json()["decided_by"] == analyst_info["email"]
    assert team.http.post(url, headers=team.owner, json={"action": "reject"}).status_code == 409

    decided = team.http.get("/v1/review?status=decided", headers=team.owner).json()
    assert [(d["status"], d["decided_by"], d["reviewer_notes"]) for d in decided] == [
        ("approved", analyst_info["email"], "known vendor")
    ]
    task = team.http.get(f"/v1/tasks/{decided[0]['task_id']}", headers=team.owner).json()
    assert task["review"]["decided_by"] == analyst_info["email"]
    logs = team.http.get("/v1/audit/logs", headers=team.owner).json()
    entry = next(e for e in logs["logs"] if e["action"] == "review.approved")
    assert entry["actor_email"] == analyst_info["email"]
    # The agent waiting for the answer is not told who the reviewer was
    assert "decided_by" not in team.http.get(f"/v1/review/{token}/status").json()


@pytest.mark.parametrize(("login", "expected"), [("owner", None), ("key", "Workspace key")])
def test_owner_and_scripts_are_told_apart(team: Team, login: str, expected: str | None) -> None:
    token = team.held_message()
    r = team.http.post(
        f"/v1/review/{token}/decide", headers=getattr(team, login), json={"action": "reject"}
    )
    assert r.json()["status"] == "rejected"
    assert r.json()["decided_by"] == (expected or team.owner_email)


# --- The dashboard on another network ----------------------------------------

HOME, CAFE = {"X-Forwarded-For": "198.51.100.7"}, {"X-Forwarded-For": "203.0.113.50"}


def _allow(http: httpx.Client, by: Headers, ip: str, **extra: str) -> httpx.Response:
    return http.post(
        "/v1/network/ip-allowlist",
        headers={**by, **HOME},
        json={"cidr_or_ip": ip, "label": ip, **extra},
    )


def test_default_allowlist_entry_leaves_the_dashboard_open_everywhere(team: Team) -> None:
    member, _ = team.join("viewer")
    assert _allow(team.http, team.owner, "198.51.100.7").json()["scope"] == "api"
    for login in (team.owner, team.owner_session, member):
        assert team.http.get("/v1/agents", headers={**login, **CAFE}).status_code == 200


def test_dashboard_can_be_opened_to_every_network_again(team: Team) -> None:
    agent = team.http.post("/v1/agents", headers=team.owner, json={"name": "bot"}).json()
    # The first entry is the only one covering HOME, so it cannot be removed first
    for ip, scope in (
        ("198.51.100.7", "dashboard"),
        ("192.0.2.1", "dashboard"),
        ("192.0.2.2", "all"),
    ):
        assert _allow(team.http, team.owner, ip, scope=scope).status_code == 200
    away = {**team.owner, **CAFE}
    assert team.http.get("/v1/agents", headers=away).status_code == 403

    r = team.http.post("/v1/network/open-dashboard", headers={**team.owner, **HOME})
    assert r.status_code == 200
    assert team.http.get("/v1/agents", headers=away).status_code == 200
    r = team.http.post(
        "/v1/firewall/inspect", headers={**_bearer(agent["api_key"]), **CAFE}, json={}
    )
    assert r.status_code == 403, "agents must stay limited"
    assert "IP_FORBIDDEN" in r.text


def test_visitors_cannot_shut_each_other_out_of_the_demo(http: httpx.Client) -> None:
    demo = {"email": "admin@a2afirewall.dev", "password": "admin12345"}
    login = http.post("/v1/auth/login", json=demo)
    owner = _session(login.json())

    for scope in ("dashboard", "all"):
        assert _allow(http, owner, "198.51.100.7", scope=scope).status_code == 403
    entry = _allow(http, owner, "198.51.100.7").json()
    url = f"/v1/network/ip-allowlist/{entry['id']}"
    assert http.patch(url, headers=owner, json={"scope": "all"}).status_code == 403
    assert http.get("/v1/agents", headers={**owner, **CAFE}).status_code == 200
    assert http.delete(url, headers=owner).status_code == 200

    r = http.post(
        "/v1/auth/change-password",
        json={
            "email": demo["email"],
            "current_password": demo["password"],
            "new_password": "visitors-password",
        },
    )
    assert r.status_code == 403
    r = http.post(
        "/v1/auth/set-password", headers=owner, json={"new_password": "visitors-password"}
    )
    assert r.status_code == 403
    assert http.post("/v1/auth/login", json=demo).status_code == 200
