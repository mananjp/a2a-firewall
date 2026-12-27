"""Applying a compliance pack changes what the firewall lets through, removing it changes it back.

They need TEST_DATABASE_URL + TEST_BACKEND_URL and auto-skip without them.
"""

from __future__ import annotations

import uuid

import httpx

from tests.integration.team import BACKEND_URL, NEEDS_SERVER, Team, bearer

pytestmark = NEEDS_SERVER

MESSAGES = {
    "aadhaar": "Aadhaar 2341 2341 2346",
    "email": "Write to ann@example.com",
    "harmless": "Summarise the 2026 report",
}


def test_a_pack_is_enforced_until_it_is_removed() -> None:
    with httpx.Client(base_url=BACKEND_URL, timeout=60) as http:
        team = Team(http)
        http.patch(
            "/v1/workspaces/me", headers=team.owner, json={"default_deny": False}
        ).raise_for_status()
        sender, receiver = (
            http.post("/v1/agents", headers=team.owner, json={"name": name}).json()
            for name in ("sender", "receiver")
        )

        def decisions() -> dict[str, str]:
            found = {}
            for name, text in MESSAGES.items():
                r = http.post(
                    "/v1/firewall/inspect",
                    headers=bearer(sender["api_key"]),
                    json={
                        "task_id": str(uuid.uuid4()),
                        "receiver_agent_id": receiver["agent_id"],
                        "task_type": "research",
                        "payload": {"text": text},
                    },
                )
                r.raise_for_status()
                found[name] = r.json()["decision"]
            return found

        def change(action: str) -> None:
            r = http.post(
                f"/v1/compliance/{action}", headers=team.owner, json={"framework": "DPDP"}
            )
            assert r.status_code == 200, r.text

        def installed_rules() -> int:
            return len(http.get("/v1/compliance/rules", headers=team.owner).json())

        everything_passes = dict.fromkeys(MESSAGES, "allow")
        assert decisions() == everything_passes
        for _ in range(2):
            change("apply")
            change("apply")
            assert installed_rules() == 2
            assert decisions() == {"aadhaar": "block", "email": "review", "harmless": "allow"}
            change("remove")
            assert installed_rules() == 0
            assert decisions() == everything_passes
