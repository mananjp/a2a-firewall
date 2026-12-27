"""Ids in an inspection request that are malformed, unknown, or somebody else's.

They need TEST_DATABASE_URL + TEST_BACKEND_URL and auto-skip without them.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Iterator
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from a2a_firewall.core.signing import compute_message_hash
from tests.integration.team import BACKEND_URL, NEEDS_SERVER, Team, bearer

pytestmark = NEEDS_SERVER


@pytest.fixture
def http() -> Iterator[httpx.Client]:
    with httpx.Client(base_url=BACKEND_URL, timeout=60) as client:
        yield client


class Pair:
    """A workspace where one agent may write to another."""

    def __init__(self, http: httpx.Client) -> None:
        self.http, self.team = http, Team(http)
        http.patch(
            "/v1/workspaces/me", headers=self.team.key, json={"default_deny": False}
        ).raise_for_status()
        self.sender, self.receiver = self.agent("planner"), self.agent("openai:gpt-4o")

    def agent(self, name: str) -> dict[str, Any]:
        return self.http.post("/v1/agents", headers=self.team.key, json={"name": name}).json()

    def send(self, **fields: Any) -> httpx.Response:
        body = {
            "task_id": str(uuid.uuid4()),
            "receiver_agent_id": self.receiver["agent_id"],
            "task_type": "research",
            "payload": {"query": "Summarise the quarterly figures"},
            **fields,
        }
        return self.http.post(
            "/v1/firewall/inspect", headers=bearer(self.sender["api_key"]), json=body
        )

    def send_without_id(self) -> str:
        body = {
            "receiver_agent_id": self.receiver["agent_id"],
            "task_type": "research",
            "payload": {"query": "hello"},
        }
        sent = self.http.post(
            "/v1/firewall/inspect", headers=bearer(self.sender["api_key"]), json=body
        )
        return str(uuid.UUID(sent.json()["task_id"]))


@pytest.fixture
def pair(http: httpx.Client) -> Pair:
    return Pair(http)


@pytest.mark.parametrize("field", ["task_id", "parent_task_id", "root_task_id"])
def test_a_malformed_task_id_is_explained(pair: Pair, field: str) -> None:
    r = pair.send(**{field: "step-1"})
    assert r.status_code == 422
    assert field in r.text and "must be a UUID" in r.text


def test_the_task_id_can_be_left_out(pair: Pair) -> None:
    ids = {pair.send(task_id=None).status_code, *(pair.send_without_id() for _ in range(2))}
    assert len(ids) == 3 and 422 in ids


def test_the_receiver_can_be_named(pair: Pair) -> None:
    r = pair.send(receiver_agent_id="openai:gpt-4o")
    assert r.status_code == 200
    lineage = pair.http.get(f"/v1/tasks/{r.json()['task_id']}/lineage", headers=pair.team.key)
    assert pair.receiver["agent_id"] in lineage.text


def test_an_unknown_receiver_is_refused(http: httpx.Client, pair: Pair) -> None:
    def refusal(receiver: str) -> str:
        r = pair.send(receiver_agent_id=receiver)
        assert r.status_code == 200, r.text  # an error would let it pass where that is allowed
        answer = r.json()
        assert (answer["decision"], answer["allowed_to_proceed"]) == ("block", False)
        assert answer["block_reason"] == "permission_denied"
        return answer["violations"][0]["details"]["hint"]

    for receiver in ("nobody", str(uuid.uuid4()), Pair(http).receiver["agent_id"]):
        assert "Not an agent of this workspace" in refusal(receiver)
    pair.agent("openai:gpt-4o")
    assert "Several agents" in refusal("openai:gpt-4o")

    events = http.get("/v1/telemetry/events", headers=pair.team.key).json()
    assert sum("unknown_receiver" in str(event) for event in events) == 4


def test_an_unknown_parent_does_not_stop_the_inspection(http: httpx.Client, pair: Pair) -> None:
    theirs = Pair(http).send().json()["task_id"]
    mine = pair.send().json()["task_id"]
    for parent, linked in ((mine, True), (theirs, False), (str(uuid.uuid4()), False)):
        r = pair.send(parent_task_id=parent)
        assert (r.status_code, r.json()["decision"]) == (200, "allow")
        lineage = pair.http.get(f"/v1/tasks/{r.json()['task_id']}/lineage", headers=pair.team.key)
        assert (parent in lineage.text) is linked


def test_a_signed_message_may_name_its_receiver(pair: Pair) -> None:
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    pair.http.post(
        "/v1/identity/register-identity",
        headers=bearer(pair.sender["api_key"]),
        json={"public_key": public},
    ).raise_for_status()

    def signed(signed_for: str, sent_to: str) -> dict[str, Any]:
        payload, now = {"query": "hello"}, time.time()
        digest = compute_message_hash(payload, pair.sender["agent_id"], signed_for, now)
        return pair.send(
            receiver_agent_id=sent_to,
            payload=payload,
            timestamp=now,
            message_hash=digest,
            sender_signature=key.sign(bytes.fromhex(digest)).hex(),
        ).json()

    assert signed("openai:gpt-4o", "openai:gpt-4o")["decision"] == "allow"
    redirected = signed("someone else", "openai:gpt-4o")
    assert (redirected["decision"], redirected["block_reason"]) == (
        "block",
        "message_hash_mismatch",
    )
