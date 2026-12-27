"""Tasks that agents hand on with delegation tokens, and the trail they leave.

They need TEST_DATABASE_URL + TEST_BACKEND_URL and auto-skip without them.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator
from typing import Any

import httpx
import pytest

from a2a_firewall.core.identity import generate_keypair, public_key_to_hex
from tests.integration.team import BACKEND_URL, NEEDS_SERVER, Team, bearer

pytestmark = NEEDS_SERVER


class Relay(Team):
    """A workspace with three agents that hand a task from one to the next."""

    def __init__(self, http: httpx.Client) -> None:
        super().__init__(http)
        self.call("PATCH", "/v1/workspaces/me", default_deny=False)
        self.a, self.b, self.c = (self.call("POST", "/v1/agents", name=n) for n in "abc")

    def call(self, method: str, path: str, key: str | None = None, **body: Any) -> Any:
        headers = bearer(key) if key else self.key
        r = self.http.request(method, path, headers=headers, json=body or None)
        assert r.status_code < 300, r.text
        return r.json()

    def mint(self, *caveats: str) -> dict[str, Any]:
        body = {"agent_id": self.a["agent_id"], "initial_caveats": list(caveats)}
        return self.call("POST", "/v1/delegation/mint", **body)["token"]

    def narrow(self, token: dict[str, Any], *caveats: str) -> dict[str, Any]:
        """The way an agent does it, with its own key."""
        body = {"token_compact": json.dumps(token), "new_caveats": list(caveats)}
        key = self.b["api_key"]
        return self.call("POST", "/v1/delegation/attenuate", key, **body)["token"]

    def send(
        self, sender: dict[str, Any], receiver: dict[str, Any], token: Any, **extra: Any
    ) -> dict[str, Any]:
        message = {
            "task_id": str(uuid.uuid4()),
            "receiver_agent_id": receiver["agent_id"],
            "task_type": "research",
            "payload": {"query": "Quarterly figures"},
            "delegation_token": token if isinstance(token, str) else json.dumps(token),
        }
        return self.call("POST", "/v1/firewall/inspect", sender["api_key"], **message | extra)


@pytest.fixture
def relay() -> Iterator[Relay]:
    with httpx.Client(base_url=BACKEND_URL, timeout=60) as http:
        yield Relay(http)


def _found(answer: dict[str, Any]) -> list[str]:
    return [v["violation_type"] for v in answer["violations"]]


def test_every_hop_is_in_the_chain(relay: Relay) -> None:
    token = relay.mint("task_type=research", "max_risk=0.5")
    root = relay.send(relay.a, relay.b, token, declared_intent="Collect public figures")
    narrower = relay.narrow(token, "max_risk=0.2")
    child = relay.send(
        relay.b,
        relay.c,
        narrower,
        root_task_id=root["task_id"],
        parent_task_id=root["task_id"],
        depth=1,
    )
    assert (root["decision"], child["decision"]) == ("allow", "allow")

    trail = relay.call("GET", f"/v1/audit/tasks/{root['task_id']}/delegation-chain")
    assert trail["declared_intent"] == "Collect public figures"
    hops = [(h["sender_name"], h["receiver_name"], h["caveats"]) for h in trail["hops"]]
    assert hops == [
        ("a", "b", ["task_type=research", "max_risk=0.5"]),
        ("b", "c", ["task_type=research", "max_risk=0.2"]),
    ]
    assert len({h["chain_hash"] for h in trail["hops"]}) == 2
    assert (
        relay.call("GET", f"/v1/audit/tasks/{child['task_id']}/delegation-chain")["hops"]
        == (trail["hops"])
    )
    exported = relay.call("GET", "/v1/audit/delegation-chains")
    assert str(exported).count(root["task_id"]) == 1


def test_a_message_without_a_token_is_not_in_the_chain(relay: Relay) -> None:
    task_id = str(uuid.uuid4())
    message = {
        "task_id": task_id,
        "receiver_agent_id": relay.b["agent_id"],
        "task_type": "research",
        "payload": {"query": "Quarterly figures"},
    }
    relay.call("POST", "/v1/firewall/inspect", relay.a["api_key"], **message)
    assert relay.call("GET", f"/v1/audit/tasks/{task_id}/delegation-chain")["hops"] == []


def test_the_limits_of_a_token_are_enforced(relay: Relay) -> None:
    token = relay.mint("task_type=research", f"receiver={relay.b['agent_id']}", "max_depth=1")
    assert relay.send(relay.a, relay.b, token)["decision"] == "allow"
    assert relay.send(relay.a, relay.b, token, depth=1)["decision"] == "allow"
    for refused in (
        relay.send(relay.a, relay.b, token, depth=2),
        relay.send(relay.a, relay.c, token),
        relay.send(relay.a, relay.b, token, task_type="payments"),
    ):
        assert refused["decision"] == "block"
        assert "non_amplification_violation" in _found(refused)
    by_name = relay.mint("task_type=research", "receiver=b")
    assert relay.send(relay.a, relay.b, by_name, receiver_agent_id="b")["decision"] == "allow"


def test_a_token_cannot_be_changed_or_widened(relay: Relay) -> None:
    token = relay.mint("task_type=research", "max_risk=0.5", "expires=2000000000")
    for changed in (
        {**token, "caveats": ["task_type=payments"]},
        {**token, "identifier": f"{token['identifier']}\ntask_type=research"},
        "garbage",
    ):
        answer = relay.send(relay.a, relay.b, changed)
        assert answer["decision"] == "block"
        assert _found(answer)[0] in ("invalid_delegation_token", "delegation_token_parse_error")
    for caveat in ("expires=2000000001", "max_risk=0.6", "task_type=payments", "x=1\ny=2"):
        body = {"token_compact": json.dumps(token), "new_caveats": [caveat]}
        r = relay.http.post(
            "/v1/delegation/attenuate", headers=bearer(relay.b["api_key"]), json=body
        )
        assert r.status_code == 403, caveat


def test_the_intent_of_another_workspace_is_not_used(relay: Relay) -> None:
    """A task id is no secret, so naming one must not reveal what it was for."""
    other = Relay(relay.http)
    token = other.mint("task_type=research")
    foreign = other.send(other.a, other.b, token, declared_intent="A secret project")
    mine = relay.send(
        relay.a, relay.b, relay.mint("task_type=research"), root_task_id=foreign["task_id"]
    )
    trail = relay.http.get(f"/v1/audit/tasks/{mine['task_id']}/delegation-chain", headers=relay.key)
    assert "secret" not in str(mine) + trail.text


def test_an_identity_card_only_vouches_for_its_own_agent(relay: Relay) -> None:
    keys = [public_key_to_hex(generate_keypair()[1]) for _ in range(2)]
    card, _ = (
        relay.call("POST", "/v1/identity/register-identity", agent["api_key"], public_key=key)[
            "card"
        ]
        for agent, key in zip((relay.a, relay.b), keys, strict=True)
    )

    def verify(agent_id: str, shown: dict[str, Any]) -> tuple[bool, str]:
        body = {"agent_id": agent_id, "card": shown}
        answer = relay.http.post("/v1/identity/verify-card", json=body).json()
        return answer["valid"], answer["reason"]

    assert verify(relay.a["agent_id"], card) == (True, "valid")
    assert verify(relay.b["agent_id"], card) == (False, "card_of_another_agent")
    changed = {**card, "public_key": keys[1]}
    assert verify(relay.a["agent_id"], changed) == (False, "invalid_signature_or_expired")
    assert verify(relay.a["agent_id"], {}) == (False, "malformed_card")
    assert verify("nope", card) == (False, "agent_not_found")
