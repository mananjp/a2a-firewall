"""A workspace with an owner and members, for tests that talk to a running server."""

from __future__ import annotations

import os
import uuid
from typing import Any

import httpx
import pytest

Headers = dict[str, str]

BACKEND_URL = os.environ.get("TEST_BACKEND_URL", "")

# For every test file that uses this module: ``pytestmark = NEEDS_SERVER``
NEEDS_SERVER = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not BACKEND_URL or not os.environ.get("TEST_DATABASE_URL"),
        reason="TEST_BACKEND_URL / TEST_DATABASE_URL not set",
    ),
]


def new_email(name: str) -> str:
    return f"{name}-{uuid.uuid4().hex}@example.com"


def bearer(token: str) -> Headers:
    return {"Authorization": f"Bearer {token}"}


def session(body: dict[str, Any]) -> Headers:
    """What the dashboard sends for someone who only has a session."""
    return {**bearer(body["session_token"]), "X-Session-Token": body["session_token"]}


class Team:
    """A workspace, its owner, and helpers to bring people in."""

    def __init__(self, http: httpx.Client) -> None:
        self.http = http
        self.owner_email = new_email("owner")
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
        self.key = bearer(body["api_key"])
        # The dashboard sends the owner's key and session together
        self.owner = {**self.key, "X-Session-Token": body["session_token"]}
        self.owner_session = session(body)

    def invite(self, role: str = "viewer", **extra: Any) -> httpx.Response:
        by = extra.pop("by", self.owner)
        body = {"email": new_email(role.replace(" ", "")), "name": role, "role": role, **extra}
        return self.http.post("/v1/rbac/members", headers=by, json=body)

    def accept(self, token: str, password: str = "member-password") -> httpx.Response:
        return self.http.post("/v1/auth/invite/accept", json={"token": token, "password": password})

    def join(self, role: str = "viewer", **extra: Any) -> tuple[Headers, dict[str, Any]]:
        invited = self.invite(role, **extra)
        invited.raise_for_status()
        joined = self.accept(invited.json()["invite_token"])
        joined.raise_for_status()
        return session(joined.json()), invited.json()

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
            headers=bearer(agents["sender"]["api_key"]),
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
