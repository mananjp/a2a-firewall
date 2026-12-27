"""Keys that survive signing in, and a complete audit log, over HTTP with a real database.

They need TEST_DATABASE_URL + TEST_BACKEND_URL and auto-skip without them.
"""

from __future__ import annotations

import asyncio
import csv
import io
import os
import uuid
from collections.abc import Iterator
from typing import Any

import asyncpg
import httpx
import pytest

from tests.integration.team import Headers, Team, bearer, session

BACKEND_URL = os.environ.get("TEST_BACKEND_URL", "")
DATABASE_URL = os.environ.get("TEST_DATABASE_URL", "")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not (BACKEND_URL and DATABASE_URL),
        reason="TEST_BACKEND_URL / TEST_DATABASE_URL not set",
    ),
]


@pytest.fixture
def http() -> Iterator[httpx.Client]:
    with httpx.Client(base_url=BACKEND_URL, timeout=20.0) as c:
        yield c


@pytest.fixture
def team(http: httpx.Client) -> Team:
    return Team(http)


def _sign_in(team: Team, password: str = "owner-password") -> dict[str, Any]:
    r = team.http.post("/v1/auth/login", json={"email": team.owner_email, "password": password})
    r.raise_for_status()
    return r.json()


def _works(team: Team, headers: Headers) -> bool:
    return team.http.get("/v1/workspaces/me", headers=headers).status_code == 200


def _log(team: Team, **filters: Any) -> list[dict[str, Any]]:
    r = team.http.get("/v1/audit/logs", headers=team.owner_session, params=filters)
    r.raise_for_status()
    return r.json()["logs"]


def _make_key_old(workspace_id: str) -> None:
    """As if the key came from a version that handed it out at every sign-in."""

    async def run() -> None:
        conn = await asyncpg.connect(DATABASE_URL.replace("+asyncpg", ""))
        try:
            await conn.execute(
                "UPDATE workspaces SET api_key_created_at = NULL WHERE id = $1",
                uuid.UUID(workspace_id),
            )
        finally:
            await conn.close()

    asyncio.run(run())


# --- Keys --------------------------------------------------------------------


def test_the_workspace_key_survives_signing_in_and_a_new_password(team: Team) -> None:
    for _ in range(2):
        body = _sign_in(team)
        assert body["api_key"] is None  # an existing key is never shown again
        assert body["key_replaced"] is False
        assert _works(team, session(body))
    team.http.post(
        "/v1/auth/change-password",
        json={
            "email": team.owner_email,
            "current_password": "owner-password",
            "new_password": "another-password",
        },
    ).raise_for_status()
    _sign_in(team, "another-password")
    assert _works(team, team.key)


def test_a_key_from_an_older_version_is_replaced_once(team: Team) -> None:
    _make_key_old(team.id)
    assert _works(team, team.key)  # scripts keep running until the owner signs in
    body = _sign_in(team)
    assert body["key_replaced"] is True
    assert body["api_key"] is None
    assert not _works(team, team.key)
    assert _works(team, session(body))
    assert _sign_in(team)["key_replaced"] is False
    assert len(_log(team, action="workspace.key_replaced")) == 1


def test_a_first_password_replaces_a_key_from_an_older_version(http: httpx.Client) -> None:
    r = http.post(
        "/v1/workspaces/register",
        json={"name": "w", "admin_email": f"owner-{uuid.uuid4().hex}@example.com"},
    )
    r.raise_for_status()
    old_key = bearer(r.json()["api_key"])
    _make_key_old(r.json()["workspace_id"])
    r = http.post(
        "/v1/auth/set-password", headers=old_key, json={"new_password": "a-good-long-password"}
    )
    r.raise_for_status()
    # Someone who is signed in with the key needs the new one to stay signed in
    new_key = bearer(r.json()["api_key"])
    assert http.get("/v1/workspaces/me", headers=old_key).status_code == 401
    assert http.get("/v1/workspaces/me", headers=new_key).status_code == 200


def test_only_people_who_manage_keys_can_replace_the_workspace_key(team: Team) -> None:
    before = team.http.get("/v1/workspaces/me", headers=team.owner_session).json()
    for role in ("viewer", "security_admin"):
        member, _ = team.join(role)
        r = team.http.post("/v1/workspaces/me/rotate-key", headers=member)
        assert r.status_code == 403
    assert _works(team, team.key)

    admin, _ = team.join("admin")
    r = team.http.post("/v1/workspaces/me/rotate-key", headers=admin)
    r.raise_for_status()
    assert not _works(team, team.key)
    assert _works(team, bearer(r.json()["api_key"]))
    assert _works(team, team.owner_session)  # people stay signed in
    after = team.http.get("/v1/workspaces/me", headers=team.owner_session).json()
    assert after["api_key_created_at"] > before["api_key_created_at"]


def test_named_keys_say_who_made_them_and_stop_working_when_revoked(team: Team) -> None:
    r = team.http.post("/v1/api-keys", headers=team.owner_session, json={"name": "nightly job"})
    r.raise_for_status()
    key, key_id = bearer(r.json()["api_key"]), r.json()["id"]
    assert _works(team, key)
    _sign_in(team)
    assert _works(team, key)

    team.http.post("/v1/agents", headers=key, json={"name": "worker"}).raise_for_status()
    made = _log(team, action="agent.created")[0]
    assert (made["actor_email"], made["actor_type"]) == ("API key 'nightly job'", "api_key")

    listed = team.http.get("/v1/api-keys", headers=team.owner_session).json()
    assert [(k["name"], k["created_by"]) for k in listed] == [("nightly job", team.owner_email)]
    assert listed[0]["last_used_at"]
    assert "api_key" not in listed[0]

    path = f"/v1/api-keys/{key_id}"
    assert team.http.delete(path, headers=team.owner_session).status_code == 200
    assert not _works(team, key)
    assert team.http.delete(path, headers=team.owner_session).status_code == 404
    assert len(_log(team, action="api_key.revoked")) == 1


# --- The audit log -----------------------------------------------------------


def test_changes_say_who_what_and_from_where(team: Team) -> None:
    http, me = team.http, team.owner_session

    def do(method: str, path: str, body: Any = None) -> Any:
        r = http.request(method, path, headers=me, json=body)
        assert r.status_code < 300, (path, r.text)
        return r.json()

    a, b = (do("POST", "/v1/agents", {"name": name})["agent_id"] for name in ("a", "b"))
    do("POST", f"/v1/agents/{a}/permissions", {"receiver_id": b, "task_type": "research"})
    do("POST", f"/v1/agents/{a}/suspend")
    do("POST", f"/v1/agents/{a}/reactivate")
    do("POST", f"/v1/agents/{a}/suspend")
    do("POST", f"/v1/ips/agents/{a}/reinstate")
    do("POST", f"/v1/agents/{a}/rotate-key")
    do("POST", "/v1/delegation/mint", {"agent_id": a})
    rule = do("POST", "/v1/policies", {"priority": 1, "name": "r", "action": "block"})
    do("DELETE", f"/v1/policies/{rule['id']}")
    do("PATCH", "/v1/workspaces/me", {"block_threshold": 0.55})
    do("PATCH", "/v1/ips/mode", {"ips_mode": "monitor"})
    do("POST", "/v1/schemas", {"task_type": "t", "version": "v9", "json_schema": {}})
    do("PUT", "/v1/dlp/policy", [{"data_class": "health", "destination": "*", "action": "block"}])
    do("POST", "/v1/compliance/apply", {"framework": "GDPR"})
    do("POST", "/v1/compliance/remove", {"framework": "GDPR"})
    do("POST", "/v1/demo/run", {"scenario": "clean"})

    log = _log(team)
    # Newest first, and in the order in which the changes were made
    assert [entry["action"] for entry in reversed(log)] == [
        "workspace.created",
        "agent.created",
        "agent.created",
        "agent.permission_added",
        "agent.suspended",
        "agent.reactivated",
        "agent.suspended",
        "agent.reinstated",
        "agent.key_replaced",
        "delegation.token_minted",
        "policy.created",
        "policy.deleted",
        "workspace.settings_updated",
        "workspace.settings_updated",
        "schema.registered",
        "dlp.policy_updated",
        "compliance.pack_installed",
        "compliance.pack_removed",
        "agent.created",
    ]
    assert {(e["actor_email"], e["actor_type"]) for e in log} == {(team.owner_email, "user")}
    assert all(entry["ip_address"] for entry in log)

    ips, thresholds = _log(team, action="workspace.settings_updated")
    assert ips["diff"] == {"before": {"ips_mode": "block"}, "after": {"ips_mode": "monitor"}}
    assert list(thresholds["diff"]["after"]) == ["block_threshold"]


def test_saving_the_same_settings_again_is_not_a_change(team: Team) -> None:
    rules = [
        {"data_class": "health", "destination": "*", "action": "block"},
        {"data_class": "contact", "destination": "*", "action": "redact"},
    ]
    for _ in range(2):
        for path, method, body in (
            ("/v1/workspaces/me", "PATCH", {"block_threshold": 0.55}),
            ("/v1/dlp/policy", "PUT", rules),
        ):
            r = team.http.request(method, path, headers=team.owner_session, json=body)
            r.raise_for_status()
        rules.reverse()
    assert len(_log(team, action="workspace.settings_updated")) == 1
    assert len(_log(team, action="dlp.policy_updated")) == 1


def test_a_permission_needs_two_agents_of_this_workspace(team: Team, http: httpx.Client) -> None:
    def agent_of(owner: Team) -> str:
        r = http.post("/v1/agents", headers=owner.owner_session, json={"name": "a"})
        return r.json()["agent_id"]

    mine, theirs = agent_of(team), agent_of(Team(http))
    for sender, receiver in ((mine, theirs), (theirs, mine), (mine, "not-an-id")):
        r = http.post(
            f"/v1/agents/{sender}/permissions",
            headers=team.owner_session,
            json={"receiver_id": receiver},
        )
        assert r.status_code == 404
    assert _log(team, action="agent.permission_added") == []


def test_secrets_and_personal_data_never_reach_the_log(team: Team) -> None:
    http, me = team.http, team.owner_session
    secret = f"sk-{uuid.uuid4().hex}"
    http.post(
        "/v1/settings/llm",
        headers=me,
        json={"provider": "openai", "base_url": f"https://llm.test/{secret}", "api_key": secret},
    ).raise_for_status()
    feed = {
        "name": "feed",
        "taxii_url": f"https://taxii.example.com/{secret}",
        "api_root": f"https://taxii.example.com/{secret}/root",
        "collection_id": "c",
        "auth_type": "basic",
        "auth_credentials": secret,
        "enabled": False,
    }
    r = http.post("/v1/taxii/feeds", headers=me, json=feed)
    r.raise_for_status()
    http.patch(
        f"/v1/taxii/feeds/{r.json()['id']}", headers=me, json={"auth_credentials": secret}
    ).raise_for_status()

    person = "123-45-6789"
    r = http.post("/v1/dlp/tokenize", headers=me, json={"text": f"SSN {person}"})
    r.raise_for_status()
    assert person not in r.json()["tokenized_text"]
    r = http.post(
        "/v1/dlp/detokenize",
        headers=me,
        json={"text": r.json()["tokenized_text"], "purpose": "refund 42"},
    )
    assert person in r.json()["text"]

    [restored] = _log(team, action="dlp.detokenized")
    assert restored["diff"] == {"purpose": "refund 42"}
    assert restored["description"] == "Restored 1 of 1 tokens to their original values"
    [llm] = _log(team, category="llm")
    assert llm["diff"]["api_key"] == "replaced"
    assert llm["diff"]["after"]["host"] == "llm.test"
    assert len(_log(team, category="threat_feed")) == 2
    everything = http.get("/v1/audit/logs/export", headers=me).text
    assert secret not in everything
    assert person not in everything


def test_automatic_suspension_is_credited_to_the_firewall(team: Team) -> None:
    http, me = team.http, team.owner_session
    http.patch("/v1/ips/mode", headers=me, json={"ips_mode": "block_and_suspend"})
    http.patch("/v1/workspaces/me", headers=me, json={"default_deny": False}).raise_for_status()
    agents = [http.post("/v1/agents", headers=me, json={"name": n}).json() for n in ("bad", "ok")]
    for _ in range(4):
        http.post(
            "/v1/firewall/inspect",
            headers=bearer(agents[0]["api_key"]),
            json={
                "task_id": str(uuid.uuid4()),
                "receiver_agent_id": agents[1]["agent_id"],
                "task_type": "research",
                "payload": {"query": "'; DROP TABLE users; -- ' UNION SELECT password FROM users"},
            },
        )
    [entry] = _log(team, action="agent.suspended")
    assert (entry["actor_email"], entry["actor_type"]) == ("A2A Firewall", "system")
    assert entry["ip_address"] is None
    assert "'bad' automatically: 3 critical violations" in entry["description"]


def test_search_and_export_cover_the_same_entries(team: Team) -> None:
    http, me = team.http, team.owner_session
    http.post("/v1/agents", headers=me, json={"name": "alpha_1"}).raise_for_status()
    http.post("/v1/agents", headers=team.key, json={"name": "beta"}).raise_for_status()

    def total(**filters: Any) -> int:
        page = http.get("/v1/audit/logs", headers=me, params={**filters, "limit": 1}).json()
        export = http.get("/v1/audit/logs/export", headers=me, params=filters).json()
        assert page["total"] == export["total"] == export["exported_count"]
        return page["total"]

    assert total() == 3
    assert total(category="agent") == 2
    assert total(category="agen") == 0
    assert total(actor_email="workspace KEY") == 1
    assert total(search="alpha_") == 1
    assert total(search="alpha%") == 0  # typed characters are not wildcards
    assert total(**{"from": "2100-01-01"}) == 0
    assert total(to="2100-01-01T00:00:00Z") == 3
    assert (
        http.get("/v1/audit/logs", headers=me, params={"from": "yesterday"}).status_code == 422
    )  # not silently ignored

    r = http.get("/v1/audit/logs/export", headers=me, params={"format": "csv", "limit": 2})
    assert r.headers["X-Total-Count"] == "3"
    rows = list(csv.DictReader(io.StringIO(r.text)))
    assert [row["actor"] for row in rows] == ["Workspace key", team.owner_email]
