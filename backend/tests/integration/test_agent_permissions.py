"""Who may send what to whom: the permissions between agents.

They need TEST_DATABASE_URL + TEST_BACKEND_URL and auto-skip without them.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import httpx
import pytest

from a2a_firewall.db.database import AsyncSessionLocal
from a2a_firewall.db.models import AgentPermission
from tests.integration.team import BACKEND_URL, NEEDS_SERVER, Headers, Team, bearer
from tests.integration.test_retention import USES_TEST_DATABASE, in_database

pytestmark = [*NEEDS_SERVER, USES_TEST_DATABASE]


@pytest.fixture
def http() -> Iterator[httpx.Client]:
    with httpx.Client(base_url=BACKEND_URL, timeout=60) as client:
        yield client


class Pair:
    """Two agents of a new workspace, in which nothing is allowed yet."""

    def __init__(self, http: httpx.Client) -> None:
        self.http, self.team = http, Team(http)
        self.sender, self.receiver = self.agent("planner"), self.agent("researcher")
        self.path = f"/v1/agents/{self.sender['agent_id']}/permissions"

    def agent(self, name: str) -> dict[str, Any]:
        r = self.http.post("/v1/agents", headers=self.team.key, json={"name": name})
        r.raise_for_status()
        return dict(r.json())

    def allow(self, by: Headers | None = None, **fields: Any) -> httpx.Response:
        body = {"receiver_id": self.receiver["agent_id"], **fields}
        return self.http.post(self.path, headers=by or self.team.key, json=body)

    def permissions(self) -> list[dict[str, Any]]:
        r = self.http.get(self.path, headers=self.team.key)
        r.raise_for_status()
        return list(r.json())

    def decision(self, task_type: str = "research") -> tuple[str, str | None]:
        r = self.http.post(
            "/v1/firewall/inspect",
            headers=bearer(self.sender["api_key"]),
            json={
                "receiver_agent_id": self.receiver["agent_id"],
                "task_type": task_type,
                "payload": {"query": "Summarise the quarterly figures"},
            },
        )
        assert r.status_code == 200, r.text
        return r.json()["decision"], r.json()["block_reason"]


def test_a_message_needs_a_permission(http: httpx.Client) -> None:
    pair = Pair(http)
    assert pair.permissions() == []
    assert pair.decision()[0] == "block"

    added = pair.allow(task_type="research")
    assert added.status_code == 200, added.text
    assert pair.decision() == ("allow", None)
    assert pair.decision("transfer_funds")[0] == "block"  # only what was allowed

    (listed,) = pair.permissions()
    assert listed == {**added.json(), "receiver_name": "researcher"}
    assert (listed["task_type"], listed["allowed"]) == ("research", True)

    removed = http.delete(f"{pair.path}/{listed['id']}", headers=pair.team.key)
    assert removed.status_code == 200, removed.text
    assert pair.permissions() == []
    assert pair.decision()[0] == "block"

    entries = http.get("/v1/audit/logs", headers=pair.team.key).json()["logs"]
    done = {e["action"]: e["description"] for e in entries}
    assert "research" in done["agent.permission_removed"]
    assert "'researcher'" in done["agent.permission_removed"]


def test_deciding_again_replaces_the_earlier_decision(http: httpx.Client) -> None:
    pair = Pair(http)
    for _ in range(2):  # the second one used to break every message between these two
        pair.allow(task_type="research").raise_for_status()
    assert len(pair.permissions()) == 1
    assert pair.decision() == ("allow", None)

    pair.allow(task_type="research", allowed=False).raise_for_status()
    assert [p["allowed"] for p in pair.permissions()] == [False]
    assert pair.decision()[0] == "block"


def test_a_task_type_counts_more_than_any(http: httpx.Client) -> None:
    pair = Pair(http)
    pair.allow().raise_for_status()
    pair.allow(task_type="transfer_funds", allowed=False).raise_for_status()
    # An empty text means any task type, like leaving it out
    pair.allow(task_type="").raise_for_status()
    assert sorted(str(p["task_type"]) for p in pair.permissions()) == ["None", "transfer_funds"]
    assert pair.decision("research") == ("allow", None)
    assert pair.decision("transfer_funds")[0] == "block"


@pytest.mark.parametrize("task_type", ["research", None], ids=["type", "any"])
def test_the_same_permission_twice_in_the_database(
    http: httpx.Client, task_type: str | None
) -> None:
    """They were added that way before. If one of them forbids it, it is forbidden."""
    pair = Pair(http)
    pair.allow(task_type=task_type).raise_for_status()

    async def add(allowed: bool) -> None:
        async with AsyncSessionLocal() as db:
            db.add(
                AgentPermission(
                    workspace_id=uuid.UUID(pair.team.id),
                    sender_id=uuid.UUID(pair.sender["agent_id"]),
                    receiver_id=uuid.UUID(pair.receiver["agent_id"]),
                    task_type=task_type,
                    allowed=allowed,
                )
            )
            await db.commit()

    in_database(lambda: add(True))
    assert pair.decision() == ("allow", None)
    in_database(lambda: add(False))
    assert pair.decision()[0] == "block"
    assert len(pair.permissions()) == 3

    pair.allow(task_type=task_type).raise_for_status()  # cleans up as well
    assert len(pair.permissions()) == 1
    assert pair.decision() == ("allow", None)


def test_only_those_who_may_change_agents(http: httpx.Client) -> None:
    pair, stranger = Pair(http), Team(http)
    permission = pair.allow().json()["id"]

    viewer, _ = pair.team.join("viewer")
    assert http.get(pair.path, headers=viewer).status_code == 200
    assert pair.allow(by=viewer).status_code == 403
    assert http.delete(f"{pair.path}/{permission}", headers=viewer).status_code == 403

    # Another workspace, and an agent's own key
    for headers in (stranger.key, bearer(pair.sender["api_key"])):
        assert http.get(pair.path, headers=headers).status_code in (401, 403, 404)
        assert pair.allow(by=headers).status_code in (401, 403, 404)
        gone = http.delete(f"{pair.path}/{permission}", headers=headers)
        assert gone.status_code in (401, 403, 404)
    assert [p["id"] for p in pair.permissions()] == [permission]


def test_unknown_permissions(http: httpx.Client) -> None:
    pair = Pair(http)
    other = pair.agent("writer")["agent_id"]
    permission = pair.allow().json()["id"]
    for path in (
        f"{pair.path}/{uuid.uuid4()}",
        f"{pair.path}/not-an-id",
        f"/v1/agents/{other}/permissions/{permission}",  # it belongs to another agent
        f"/v1/agents/not-an-id/permissions/{permission}",
    ):
        assert http.delete(path, headers=pair.team.key).status_code == 404, path
    assert len(pair.permissions()) == 1
