"""Tokenized values are stored encrypted, and only those who may see them get them back.

They need TEST_DATABASE_URL + TEST_BACKEND_URL and auto-skip without them.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import httpx
import pytest
from sqlalchemy import text

from a2a_firewall.core.retention_engine import purge_due_workspaces
from a2a_firewall.db.database import AsyncSessionLocal
from tests.integration.team import BACKEND_URL, NEEDS_SERVER, Headers, Team, bearer
from tests.integration.test_retention import USES_TEST_DATABASE, in_database

pytestmark = [*NEEDS_SERVER, USES_TEST_DATABASE]

CARD, SSN = "4111 1111 1111 1111", "123-45-6789"


class Vault:
    def __init__(self, http: httpx.Client) -> None:
        self.http, self.team = http, Team(http)

    def _text(self, action: str, by: Headers, **body: Any) -> str:
        r = self.http.post(f"/v1/dlp/{action}", headers=by, json=body)
        assert r.status_code == 200, r.text
        return r.json()["text" if action == "detokenize" else "tokenized_text"]

    def tokenize(self, value: str, by: Headers | None = None, **extra: Any) -> str:
        return self._text("tokenize", by or self.team.key, text=value, **extra)

    def restore(self, value: str, by: Headers | None = None) -> str:
        return self._text("detokenize", by or self.team.key, text=value, purpose="refund 42")

    def agent(self) -> Headers:
        r = self.http.post("/v1/agents", headers=self.team.key, json={"name": "helper"})
        r.raise_for_status()
        return bearer(r.json()["api_key"])

    def stored(self) -> list[Any]:
        async def work() -> list[Any]:
            async with AsyncSessionLocal() as db:
                rows = await db.execute(
                    text("SELECT * FROM dlp_tokens WHERE workspace_id = :id ORDER BY token"),
                    {"id": self.team.id},
                )
                return list(rows.mappings())

        return in_database(work)

    def expire(self) -> None:
        async def work() -> None:
            async with AsyncSessionLocal() as db:
                await db.execute(
                    text("UPDATE dlp_tokens SET expires_at = now() WHERE workspace_id = :id"),
                    {"id": self.team.id},
                )
                await db.commit()

        in_database(work)


@pytest.fixture
def vault() -> Iterator[Vault]:
    with httpx.Client(base_url=BACKEND_URL, timeout=60) as http:
        yield Vault(http)


def test_values_are_stored_encrypted_and_restored(vault: Vault) -> None:
    message = f"Refund {CARD}, then {SSN}, then {CARD} again"
    hidden = vault.tokenize(message)
    assert CARD not in hidden
    assert SSN not in hidden
    rows = vault.stored()
    assert len(rows) == 2
    assert CARD not in str(rows)
    assert SSN not in str(rows)
    # An assistant that shouts, adds something or answers with only a part of it
    assert vault.restore(hidden) == message
    assert vault.restore(f"DONE: {hidden.upper()}!") == f"DONE: {message.upper()}!"
    assert vault.tokenize(message) == hidden
    assert len(vault.stored()) == 2


def test_every_kind_of_token_can_be_restored(vault: Vault) -> None:
    for kind in ("card number", "a-b", "", "x" * 300):
        assert vault.restore(vault.tokenize(f"Card {CARD}.", entity_type=kind)) == f"Card {CARD}."
    r = vault.http.post(
        "/v1/dlp/inspect",
        headers=vault.team.key,
        json={"text": f"Card {CARD}.", "destination": "external", "tokenize": True},
    )
    assert r.json()["action"] == "tokenize"
    assert vault.restore(r.json()["transformed_text"]) == f"Card {CARD}."


def test_many_values_at_once(vault: Vault) -> None:
    message = " ".join(f"person{i}@example.com" for i in range(5000))
    hidden = vault.tokenize(message)
    assert "@" not in hidden
    assert vault.restore(hidden) == message


def test_agents_can_hide_personal_data_but_not_restore_it(vault: Vault) -> None:
    agent = vault.agent()
    hidden = vault.tokenize(f"SSN {SSN}", by=agent)
    r = vault.http.post(
        "/v1/dlp/detokenize", headers=agent, json={"text": hidden, "purpose": "curious"}
    )
    assert r.status_code == 403
    assert SSN not in r.text
    assert vault.restore(hidden) == f"SSN {SSN}"
    analyst, _ = vault.team.join("soc_analyst")
    r = vault.http.post(
        "/v1/dlp/detokenize", headers=analyst, json={"text": hidden, "purpose": "curious"}
    )
    assert r.status_code == 403
    security_admin, _ = vault.team.join("security_admin")
    assert vault.restore(hidden, by=security_admin) == f"SSN {SSN}"


def test_tokens_mean_nothing_elsewhere(vault: Vault) -> None:
    hidden = vault.tokenize(f"SSN {SSN}")
    unknown = f"tok_pii_{uuid.uuid4().hex}"
    assert vault.restore(f"{hidden} {unknown}") == f"SSN {SSN} {unknown}"
    assert Vault(vault.http).restore(hidden) == hidden


def test_values_are_forgotten_after_a_while(vault: Vault) -> None:
    hidden = vault.tokenize(f"SSN {SSN}")
    vault.expire()
    assert vault.restore(hidden) == hidden
    # Used again: kept for longer
    assert vault.tokenize(f"SSN {SSN}") == hidden
    assert vault.restore(hidden) == f"SSN {SSN}"
    in_database(purge_due_workspaces)
    assert vault.restore(hidden) == f"SSN {SSN}"
    # Also in a workspace without a daily clean-up
    vault.expire()
    in_database(purge_due_workspaces)
    assert vault.stored() == []
