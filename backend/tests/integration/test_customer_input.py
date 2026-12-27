"""Schemas and addresses that a workspace configures.

They need TEST_DATABASE_URL + TEST_BACKEND_URL and auto-skip without them.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import httpx
import pytest

from tests.integration.team import BACKEND_URL, NEEDS_SERVER, Team, bearer

pytestmark = NEEDS_SERVER


@pytest.fixture
def team() -> Iterator[Team]:
    with httpx.Client(base_url=BACKEND_URL, timeout=60) as http:
        yield Team(http)


def _register(team: Team, schema: dict[str, Any]) -> httpx.Response:
    body = {"task_type": "research", "version": "v1", "json_schema": schema}
    return team.http.post("/v1/schemas", headers=team.key, json=body)


def test_an_unusable_schema_is_refused(team: Team) -> None:
    r = _register(team, {"type": "nonsense"})
    assert r.status_code == 400
    assert "json_schema: This is not a valid JSON schema" in r.json()["detail"]
    assert team.http.get("/v1/audit/logs?category=schema", headers=team.key).json()["logs"] == []


def test_registering_a_version_again_replaces_it(team: Team) -> None:
    team.http.patch("/v1/workspaces/me", headers=team.key, json={"default_deny": False})
    sender, receiver = (
        team.http.post("/v1/agents", headers=team.key, json={"name": name}).json()
        for name in ("sender", "receiver")
    )

    def decision(payload: dict[str, Any]) -> str:
        r = team.http.post(
            "/v1/firewall/inspect",
            headers=bearer(sender["api_key"]),
            json={
                "task_id": str(uuid.uuid4()),
                "receiver_agent_id": receiver["agent_id"],
                "task_type": "research",
                "payload": payload,
            },
        )
        assert r.status_code == 200, r.text
        return r.json()["decision"]

    for field, other in (("query", "topic"), ("topic", "query")):
        assert _register(team, {"required": [field]}).status_code == 200
        assert decision({field: "Quarterly figures"}) == "allow"
        assert decision({other: "Quarterly figures"}) == "block"


@pytest.mark.parametrize("path", ["/v1/settings/llm", "/v1/settings/llm/test"])
def test_an_internal_llm_address_is_refused(team: Team, path: str) -> None:
    body = {"provider": "openai", "api_key": "sk-test", "base_url": "https://10.0.0.5/v1"}
    r = team.http.post(path, headers=team.key, json=body)
    assert r.status_code == 400
    assert r.json()["detail"] == "base_url: '10.0.0.5' is not a public address"
