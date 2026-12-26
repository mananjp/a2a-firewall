"""Bypass regressions, exercised over HTTP against a real backend and Postgres.

Each of these once passed the mocked unit suite while being exploitable. They
need TEST_DATABASE_URL + TEST_BACKEND_URL and auto-skip without them.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import uuid
from collections.abc import Iterator
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

BACKEND_URL = os.environ.get("TEST_BACKEND_URL", "")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(
        not (BACKEND_URL and os.environ.get("TEST_DATABASE_URL")),
        reason="TEST_BACKEND_URL / TEST_DATABASE_URL not set",
    ),
]


@pytest.fixture
def http() -> Iterator[httpx.Client]:
    with httpx.Client(base_url=BACKEND_URL, timeout=20.0) as c:
        yield c


def _auth(key: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key}"}


@pytest.fixture
def mesh(http: httpx.Client) -> dict[str, Any]:
    """A workspace with a sender allowed to message a receiver."""
    r = http.post(
        "/v1/workspaces/register",
        json={"name": "gaps", "admin_email": f"gaps-{uuid.uuid4().hex}@test.local"},
    )
    r.raise_for_status()
    ws = r.json()
    agents = {}
    for name in ("sender", "receiver"):
        r = http.post("/v1/agents", headers=_auth(ws["api_key"]), json={"name": name})
        r.raise_for_status()
        agents[name] = r.json()
    r = http.patch("/v1/workspaces/me", headers=_auth(ws["api_key"]), json={"default_deny": False})
    r.raise_for_status()
    return {
        "ws_id": ws["workspace_id"],
        "ws_key": ws["api_key"],
        "agent_id": agents["sender"]["agent_id"],
        "agent_key": agents["sender"]["api_key"],
        "receiver_id": agents["receiver"]["agent_id"],
    }


def _inspect(http: httpx.Client, mesh: dict[str, Any], **over: Any) -> dict[str, Any]:
    body = {
        "task_id": str(uuid.uuid4()),
        "receiver_agent_id": mesh["receiver_id"],
        "task_type": "research",
        "payload": {"q": "summarise the quarterly report"},
        **over,
    }
    r = http.post("/v1/firewall/inspect", headers=_auth(mesh["agent_key"]), json=body)
    assert r.status_code == 200, r.text
    return r.json()


# --- agent keys are not workspace admins -----------------------------------


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("POST", "/v1/policies", {"priority": 1, "name": "allow-all", "action": "allow"}),
        ("PATCH", "/v1/workspaces/me", {"block_threshold": 1.0}),
        ("PATCH", "/v1/ips/mode", {"ips_mode": "monitor"}),
        ("GET", "/v1/review", None),
        ("GET", "/v1/api-keys", None),
        ("POST", "/v1/api-keys", {"name": "backdoor"}),
        ("POST", "/v1/delegation/mint", {"agent_id": "x", "initial_caveats": []}),
        ("GET", "/v1/tasks", None),
    ],
)
def test_agent_key_cannot_reach_control_plane(
    http: httpx.Client, mesh: dict[str, Any], method: str, path: str, body: Any
) -> None:
    r = http.request(method, path, headers=_auth(mesh["agent_key"]), json=body)
    assert r.status_code == 403, f"{method} {path} -> {r.status_code} {r.text}"


def test_agent_key_keeps_data_plane_access(http: httpx.Client, mesh: dict[str, Any]) -> None:
    decided = _inspect(http, mesh)
    headers = _auth(mesh["agent_key"])
    assert http.get(f"/v1/evidence/{decided['evidence_id']}", headers=headers).status_code == 200
    r = http.post("/v1/dlp/inspect", headers=headers, json={"text": "hello"})
    assert r.status_code == 200, r.text


def test_agent_cannot_approve_its_own_review(http: httpx.Client, mesh: dict[str, Any]) -> None:
    r = http.post(
        "/v1/policies",
        headers=_auth(mesh["ws_key"]),
        json={"priority": 1, "name": "needs-human", "action": "review"},
    )
    assert r.status_code == 200, r.text
    task_id = str(uuid.uuid4())
    held = _inspect(http, mesh, task_id=task_id)
    assert held["decision"] == "review"
    assert held["allowed_to_proceed"] is False

    decide = f"/v1/review/{held['review_token']}/decide"
    r = http.post(decide, headers=_auth(mesh["agent_key"]), json={"action": "approve"})
    assert r.status_code == 403
    r = http.post(decide, headers=_auth(mesh["ws_key"]), json={"action": "approve"})
    assert r.status_code == 200, r.text

    retried = _inspect(http, mesh, task_id=task_id)
    assert (retried["decision"], retried["allowed_to_proceed"]) == ("allow", True)


# --- a decided task_id cannot be reused for something else -------------------


def test_task_id_reuse_with_other_payload_is_blocked(
    http: httpx.Client, mesh: dict[str, Any]
) -> None:
    task_id = str(uuid.uuid4())
    assert _inspect(http, mesh, task_id=task_id)["decision"] == "allow"
    assert _inspect(http, mesh, task_id=task_id)["idempotent_replay"] is True

    swapped = _inspect(http, mesh, task_id=task_id, payload={"q": "'; DROP TABLE users; --"})
    assert swapped["decision"] == "block"
    assert swapped["allowed_to_proceed"] is False
    assert swapped["block_reason"] == "task_id_conflict"


# --- Ed25519 signatures are actually verified --------------------------------


def _signed(mesh: dict[str, Any], key: Ed25519PrivateKey, payload: dict[str, Any]) -> dict:
    ts = time.time()
    canonical = json.dumps(
        {
            "payload": payload,
            "sender": mesh["agent_id"],
            "receiver": mesh["receiver_id"],
            "ts": ts,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(canonical.encode()).digest()
    return {
        "payload": payload,
        "timestamp": ts,
        "message_hash": digest.hex(),
        "sender_signature": key.sign(digest).hex(),
    }


def test_signature_enforced_over_http(http: httpx.Client, mesh: dict[str, Any]) -> None:
    key = Ed25519PrivateKey.generate()
    r = http.post(
        "/v1/identity/register-identity",
        headers=_auth(mesh["agent_key"]),
        json={"public_key": key.public_key().public_bytes_raw().hex()},
    )
    assert r.status_code == 200, r.text

    good = _signed(mesh, key, {"q": "summarise"})
    assert _inspect(http, mesh, **good)["decision"] == "allow"

    # Even an explicit allow-everything policy must not rescue a bad signature.
    r = http.post(
        "/v1/policies",
        headers=_auth(mesh["ws_key"]),
        json={"priority": 1, "name": "allow-all", "action": "allow"},
    )
    assert r.status_code == 200, r.text

    forged = _inspect(http, mesh, **_signed(mesh, Ed25519PrivateKey.generate(), {"q": "summarise"}))
    assert (forged["decision"], forged["block_reason"]) == ("block", "invalid_signature")

    tampered = _inspect(http, mesh, **{**good, "payload": {"q": "something else"}})
    assert (tampered["decision"], tampered["block_reason"]) == ("block", "message_hash_mismatch")


# --- IP allowlist ------------------------------------------------------------


@pytest.mark.parametrize("expires_at", [None, "2099-01-01T00:00:00Z"])
def test_ip_allowlist_applies_to_workspace_keys(
    http: httpx.Client, mesh: dict[str, Any], expires_at: str | None
) -> None:
    r = http.post(
        "/v1/network/ip-allowlist",
        headers=_auth(mesh["ws_key"]),
        json={"cidr_or_ip": "203.0.113.7", "label": "office", "expires_at": expires_at},
    )
    assert r.status_code == 200, r.text

    for headers in (
        _auth(mesh["ws_key"]),
        _auth(mesh["agent_key"]),
        {**_auth("junk"), "X-Workspace-Key": mesh["ws_key"]},
    ):
        r = http.get("/v1/workspaces/me", headers=headers)
        assert r.status_code == 403, r.text
        assert r.json()["error"]["code"] == "IP_FORBIDDEN"
