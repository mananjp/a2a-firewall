"""Quarantining a workflow has to stop it, and releasing it has to let it go on.

They need TEST_DATABASE_URL + TEST_BACKEND_URL and auto-skip without them.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import httpx
import pytest

from tests.integration.team import BACKEND_URL, NEEDS_SERVER, Headers, Team, bearer

pytestmark = NEEDS_SERVER


@pytest.fixture
def http() -> Iterator[httpx.Client]:
    with httpx.Client(base_url=BACKEND_URL, timeout=60) as client:
        yield client


class Mesh:
    """A workspace with three agents that may all talk to each other."""

    def __init__(self, http: httpx.Client) -> None:
        self.http, self.team = http, Team(http)
        self.set(default_deny=False, risk_threshold_review=0.99, risk_threshold_block=0.99)
        self.agents = [
            http.post("/v1/agents", headers=self.team.key, json={"name": name}).json()
            for name in ("planner", "researcher", "writer")
        ]

    def set(self, **settings: Any) -> None:
        r = self.http.patch("/v1/workspaces/me", headers=self.team.key, json=settings)
        r.raise_for_status()

    def message(self, sender: int = 0, **extra: Any) -> dict[str, Any]:
        """A message from one agent to the next."""
        return {
            "task_id": str(uuid.uuid4()),
            "receiver_agent_id": self.agents[(sender + 1) % 3]["agent_id"],
            "task_type": "research",
            "payload": {"query": "Summarise the quarterly figures"},
            **extra,
        }

    def inspect(self, message: dict[str, Any], sender: int = 0) -> dict[str, Any]:
        r = self.http.post(
            "/v1/firewall/inspect", headers=bearer(self.agents[sender]["api_key"]), json=message
        )
        assert r.status_code == 200, r.text
        return r.json()

    def send(self, sender: int = 0, **extra: Any) -> dict[str, Any]:
        return self.inspect(self.message(sender, **extra), sender)

    def workflow(self, root: str, action: str = "", by: Headers | None = None) -> httpx.Response:
        url, headers = f"/v1/workflows/{root}", by or self.team.key
        if action:
            return self.http.post(f"{url}/{action}", headers=headers)
        return self.http.get(url, headers=headers)


@pytest.fixture
def mesh(http: httpx.Client) -> Mesh:
    return Mesh(http)


def refused(answer: dict[str, Any]) -> bool:
    return (
        answer["decision"] == "block"
        and not answer["allowed_to_proceed"]
        and answer["block_reason"] == "workflow_quarantined"
    )


def test_quarantine_stops_the_whole_workflow_and_nothing_else(mesh: Mesh) -> None:
    first = mesh.message()
    root = first["task_id"]
    assert mesh.inspect(first)["decision"] == "allow"
    # Started from the workflow, but declared as a new one before anyone reacted
    branch = mesh.message(sender=1, parent_task_id=root)
    assert mesh.inspect(branch, sender=1)["decision"] == "allow"
    other = mesh.message()
    assert mesh.inspect(other)["decision"] == "allow"

    done = mesh.workflow(root, "quarantine")
    assert (done.status_code, done.json()["quarantined"]) == (200, True)
    assert mesh.workflow(root).json()["state"]["quarantined"] is True
    listed = mesh.http.get("/v1/workflows", headers=mesh.team.key).json()
    assert {w["root_task_id"]: w["quarantined"] for w in listed}[root] is True

    assert refused(mesh.send(root_task_id=root)), "names the workflow"
    assert refused(mesh.send(sender=1, parent_task_id=root)), "only names a parent in it"
    assert refused(mesh.send(sender=2, parent_task_id=branch["task_id"])), "descends from it"
    assert refused(mesh.send(parent_task_id=root, root_task_id=str(uuid.uuid4()))), (
        "claims to be another workflow"
    )
    assert refused(mesh.inspect(first)), "an earlier permission is not repeated"

    assert mesh.send()["decision"] == "allow", "a new workflow of the same agent"
    assert mesh.send(root_task_id=other["task_id"])["decision"] == "allow", "another workflow"
    agents = mesh.http.get("/v1/agents", headers=mesh.team.key).json()
    assert {a["status"] for a in agents} == {"active"}, "refusals do not suspend an agent"


def test_release_lets_it_continue(mesh: Mesh) -> None:
    root = mesh.message()["task_id"]
    mesh.send(root_task_id=root)
    mesh.workflow(root, "quarantine").raise_for_status()
    for _ in range(3):
        assert refused(mesh.send(root_task_id=root))

    done = mesh.workflow(root, "release")
    assert (done.status_code, done.json()["quarantined"]) == (200, False)
    assert mesh.send(root_task_id=root)["decision"] == "allow"
    state = mesh.workflow(root).json()["state"]
    assert state["quarantined"] is False
    assert state["anomalies"] == [], "refused messages are not held against the workflow"

    # Both are safe to repeat, and only real changes are recorded
    assert mesh.workflow(root, "release").status_code == 200
    log = mesh.http.get("/v1/audit/logs?category=workflow", headers=mesh.team.key).json()["logs"]
    assert [e["action"] for e in log] == ["workflow.released", "workflow.quarantined"]
    assert {e["actor_email"] for e in log} != {None}


def test_a_workflow_can_have_a_root_that_is_not_a_message(mesh: Mesh) -> None:
    """The n8n node makes up a root id for each run."""
    root = str(uuid.uuid4())
    assert mesh.send(root_task_id=root)["decision"] == "allow"
    listed = mesh.http.get("/v1/workflows", headers=mesh.team.key).json()
    assert root in {w["root_task_id"] for w in listed}
    mesh.workflow(root, "quarantine").raise_for_status()
    assert refused(mesh.send(root_task_id=root))


def test_quarantine_stays_inside_the_workspace(http: httpx.Client, mesh: Mesh) -> None:
    neighbour, root = Mesh(http), str(uuid.uuid4())
    for m in (mesh, neighbour):
        assert m.send(root_task_id=root)["decision"] == "allow"
    mesh.workflow(root, "quarantine").raise_for_status()
    assert refused(mesh.send(root_task_id=root))
    assert neighbour.send(root_task_id=root)["decision"] == "allow"
    theirs = neighbour.message()
    neighbour.inspect(theirs)
    assert mesh.workflow(theirs["task_id"], "quarantine").status_code == 404
    assert mesh.workflow(theirs["task_id"], "release").status_code == 404


def test_held_messages_wait_for_the_release(mesh: Mesh) -> None:
    rule = {"priority": 1, "name": "hold", "action": "review"}
    mesh.http.post("/v1/policies", headers=mesh.team.key, json=rule).raise_for_status()
    held = [mesh.message(), mesh.message()]
    tokens = [mesh.inspect(m)["review_token"] for m in held]
    for m in held:
        mesh.workflow(m["task_id"], "quarantine").raise_for_status()

    def decide(token: str, action: str) -> httpx.Response:
        url = f"/v1/review/{token}/decide"
        return mesh.http.post(url, headers=mesh.team.key, json={"action": action})

    assert decide(tokens[0], "approve").status_code == 409
    assert decide(tokens[1], "reject").status_code == 200
    mesh.workflow(held[0]["task_id"], "release").raise_for_status()
    assert decide(tokens[0], "approve").status_code == 200


def test_a_critical_anomaly_quarantines_once(mesh: Mesh) -> None:
    root = mesh.message()["task_id"]
    mesh.send(root_task_id=root)
    loop = mesh.message(root_task_id=root)
    mesh.inspect({**loop, "parent_task_id": loop["task_id"]})
    assert refused(mesh.send(root_task_id=root))
    alerts = mesh.http.get("/v1/soc/alerts", headers=mesh.team.key).json()
    assert "Workflow Quarantined Automatically" in str(alerts)
    log = mesh.http.get("/v1/audit/logs?category=workflow", headers=mesh.team.key).json()["logs"]
    assert "automatically" in log[0]["description"]

    # Someone looked at it and let it go on: the same finding does not stop it again
    mesh.workflow(root, "release").raise_for_status()
    for _ in range(2):
        assert mesh.send(root_task_id=root)["decision"] == "allow"
    assert mesh.workflow(root).json()["state"]["quarantined"] is False


def test_only_some_roles_can_stop_a_workflow(mesh: Mesh) -> None:
    root = mesh.message()["task_id"]
    mesh.send(root_task_id=root)
    viewer, _ = mesh.team.join("viewer")
    analyst, _ = mesh.team.join("soc_analyst")
    for action in ("quarantine", "release"):
        assert mesh.workflow(root, action, by=viewer).status_code == 403
        assert mesh.workflow(root, action, by=analyst).status_code == 200
