"""Usage counters and budgets, with a real database: every message counts, also those that
arrive at the same moment, and every month begins at zero."""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from sqlalchemy import select, update

from a2a_firewall.core.spend_manager import estimate_tokens
from a2a_firewall.db.database import AsyncSessionLocal
from a2a_firewall.db.models import (
    Account,
    AccountWorkspace,
    AgentSpendLimit,
    UsageMeter,
    WorkspaceSpendLimit,
)
from tests.integration.team import BACKEND_URL, NEEDS_SERVER, Team, bearer
from tests.integration.test_retention import USES_TEST_DATABASE, in_database

pytestmark = [*NEEDS_SERVER, USES_TEST_DATABASE]

PAYLOAD = {"query": "Summarise the report"}


class Mesh:
    def __init__(self, http: httpx.Client) -> None:
        self.http, self.team = http, Team(http)
        settings = {"default_deny": False, "fail_mode": "open"}
        http.patch("/v1/workspaces/me", headers=self.team.key, json=settings)
        self.sender, self.receiver = (
            http.post("/v1/agents", headers=self.team.key, json={"name": name}).json()
            for name in ("sender", "receiver")
        )

    def send(self, *_: Any) -> dict[str, Any]:
        message = {
            "task_id": str(uuid.uuid4()),
            "receiver_agent_id": self.receiver["agent_id"],
            "task_type": "research",
            "payload": PAYLOAD,
        }
        key = bearer(self.sender["api_key"])
        r = self.http.post("/v1/firewall/inspect", headers=key, json=message)
        assert r.status_code == 200, r.text
        return r.json()

    def spend(self) -> dict[str, Any]:
        r = self.http.get("/v1/spend/overview", headers=self.team.key)
        assert r.status_code == 200, r.text
        return r.json()

    def limit_the_agent(self, tokens: int) -> None:
        self.http.put(
            f"/v1/spend/agents/{self.sender['agent_id']}",
            headers=self.team.key,
            json={"monthly_budget_usd": 100, "token_budget": tokens},
        ).raise_for_status()

    def rows(self, model: Any) -> list[Any]:
        async def read() -> list[Any]:
            async with AsyncSessionLocal() as db:
                found = select(model).where(model.workspace_id == uuid.UUID(self.team.id))
                return list((await db.execute(found)).scalars())

        return in_database(read)

    def change(self, model: Any, *where: Any, **values: Any) -> None:
        async def write() -> None:
            async with AsyncSessionLocal() as db:
                await db.execute(update(model).where(*where).values(**values))
                await db.commit()

        in_database(write)


@pytest.fixture
def mesh() -> Iterator[Mesh]:
    with httpx.Client(base_url=BACKEND_URL, timeout=60) as http:
        yield Mesh(http)


def test_first_messages_at_the_same_moment(mesh: Mesh) -> None:
    mesh.limit_the_agent(1_000_000)
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(mesh.send, range(16)))
    assert {r["decision"] for r in results} == {"allow"}

    (meter,) = mesh.rows(UsageMeter)
    assert meter.inspections_count == 16
    (workspace,), (agent,) = mesh.rows(WorkspaceSpendLimit), mesh.rows(AgentSpendLimit)
    assert workspace.current_tokens == agent.current_tokens == 16 * estimate_tokens(PAYLOAD)
    assert mesh.send()["decision"] == "allow"


def test_a_new_month_begins_at_zero(mesh: Mesh) -> None:
    mesh.limit_the_agent(1000)
    mesh.send()
    of_workspace = WorkspaceSpendLimit.workspace_id == uuid.UUID(mesh.team.id)
    of_agent = AgentSpendLimit.agent_id == uuid.UUID(mesh.sender["agent_id"])

    mesh.change(AgentSpendLimit, of_agent, current_tokens=1000)
    assert mesh.send()["block_reason"] == "agent_spend_limit_exceeded"
    mesh.change(WorkspaceSpendLimit, of_workspace, current_tokens=10_000_000)
    assert mesh.send()["block_reason"] == "workspace_spend_limit_exceeded"

    last_month = datetime.now(UTC) - timedelta(days=32)
    mesh.change(WorkspaceSpendLimit, of_workspace, last_reset_at=last_month)
    assert mesh.spend()["current_tokens"] == 0
    assert mesh.send()["decision"] == "allow"
    (agent,) = mesh.rows(AgentSpendLimit)
    assert agent.current_tokens == mesh.spend()["current_tokens"] == estimate_tokens(PAYLOAD)


def test_a_higher_plan_helps_at_once(mesh: Mesh) -> None:
    mesh.send()
    (meter,) = mesh.rows(UsageMeter)
    used_up = {"inspections_count": meter.inspections_limit}
    mesh.change(UsageMeter, UsageMeter.id == meter.id, **used_up)
    assert mesh.send()["decision"] == "rate_limited"

    owner = select(AccountWorkspace.account_id).where(
        AccountWorkspace.workspace_id == uuid.UUID(mesh.team.id)
    )
    mesh.change(Account, Account.id.in_(owner), tier="enterprise")
    assert mesh.send()["decision"] == "allow"
