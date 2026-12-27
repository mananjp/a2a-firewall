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


def test_everybody_can_check_the_evidence(http: httpx.Client, mesh: dict[str, Any]) -> None:
    _inspect(http, mesh, payload={"q": "summarise"})
    key = http.get("/v1/identity/workspace-identity", headers=_auth(mesh["ws_key"])).json()
    evidence = http.get("/v1/evidence", headers=_auth(mesh["ws_key"])).json()
    assert {e["signer_public_key"] for e in evidence} == {key["root_public_key"]}


def test_signature_enforced_over_http(http: httpx.Client, mesh: dict[str, Any]) -> None:
    key = Ed25519PrivateKey.generate()

    def register(api_key: str, public_key: str) -> httpx.Response:
        return http.post(
            "/v1/identity/register-identity",
            headers=_auth(api_key),
            json={"public_key": public_key},
        )

    # A key can't be replaced later. The workspace key stands for its first agent elsewhere.
    public_key = key.public_key().public_bytes_raw().hex()
    assert register(mesh["agent_key"], public_key[:-2]).status_code == 422
    assert register(mesh["ws_key"], public_key).status_code == 403
    r = register(mesh["agent_key"], public_key)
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


def test_the_sender_is_told_why_a_message_was_stopped(
    http: httpx.Client, mesh: dict[str, Any]
) -> None:
    def policy(name: str, **extra: Any) -> None:
        r = http.post(
            "/v1/policies",
            headers=_auth(mesh["ws_key"]),
            json={"priority": 5, "name": name, "task_type": name, **extra},
        )
        assert r.status_code == 200, r.text

    def reason(**message: Any) -> tuple[str, str | None]:
        answer = _inspect(http, mesh, **message)
        return answer["decision"], answer["block_reason"]

    policy("payment", action="block", block_reason="Payments need a ticket")
    policy("export", action="block")
    policy("refund", action="review", block_reason="Refunds are checked by finance")
    ordinary = {"q": "summarise"}
    assert reason(task_type="payment", payload=ordinary) == ("block", "Payments need a ticket")
    assert reason(task_type="export", payload=ordinary) == ("block", "policy: export")
    assert reason(task_type="refund", payload=ordinary) == (
        "review",
        "Refunds are checked by finance",
    )
    assert reason(payload=ordinary) == ("allow", None)
    attack = {"id": "1' UNION SELECT password FROM users --"}
    assert reason(payload=attack) == ("block", "sql_injection")


# --- IP allowlist ------------------------------------------------------------

ADMIN_IP = "198.51.100.7"
AGENT_IP = "203.0.113.7"
OTHER_IP = "192.0.2.99"


def _from(ip: str, *creds: dict[str, str]) -> dict[str, str]:
    headers = {"X-Forwarded-For": ip}
    for c in creds:
        headers.update(c)
    return headers


@pytest.fixture
def admin(http: httpx.Client) -> dict[str, Any]:
    """A signed-in dashboard user. The dashboard sends the session and workspace key together."""
    r = http.post(
        "/v1/auth/register",
        json={
            "email": f"admin-{uuid.uuid4().hex}@example.com",
            "password": uuid.uuid4().hex + "Aa1!",
        },
    )
    r.raise_for_status()
    body = r.json()
    session = body["session_token"]
    creds = {**_auth(body["api_key"]), "X-Workspace-Key": body["api_key"]}
    r = http.post("/v1/agents", headers=creds, json={"name": "a"})
    r.raise_for_status()
    return {
        "browser": {**creds, "X-Session-Token": session},
        "agent": _auth(r.json()["api_key"]),
        "every_login": [
            _auth(session),
            _auth(body["api_key"]),
            {**creds, "X-Session-Token": session},
            {**_auth("junk"), "X-Workspace-Key": body["api_key"]},
            {**_auth("junk"), "X-Session-Token": session},
        ],
    }


def _allow(http: httpx.Client, admin: dict[str, Any], ip: str, scope: str, **extra: Any) -> Any:
    return http.post(
        "/v1/network/ip-allowlist",
        headers=_from(ADMIN_IP, admin["browser"]),
        json={"cidr_or_ip": ip, "label": "x", "scope": scope, **extra},
    )


def _is_ip_blocked(r: httpx.Response) -> bool:
    return r.status_code == 403 and r.json().get("error", {}).get("code") == "IP_FORBIDDEN"


@pytest.mark.parametrize("expires_at", [None, "2099-01-01T00:00:00Z"])
def test_agent_allowlist_does_not_lock_out_the_dashboard(
    http: httpx.Client, admin: dict[str, Any], expires_at: str | None
) -> None:
    assert _allow(http, admin, AGENT_IP, "api", expires_at=expires_at).status_code == 200

    evidence = "/v1/evidence/00000000-0000-0000-0000-000000000000"
    assert _is_ip_blocked(http.get(evidence, headers=_from(OTHER_IP, admin["agent"])))
    assert not _is_ip_blocked(http.get(evidence, headers=_from(AGENT_IP, admin["agent"])))

    for login in admin["every_login"]:
        for path in ("/v1/review", "/v1/network/ip-allowlist"):
            r = http.get(path, headers=_from(OTHER_IP, login))
            assert r.status_code == 200, r.text


@pytest.mark.parametrize("scope", ["dashboard", "all"])
def test_dashboard_allowlist_covers_every_login(
    http: httpx.Client, admin: dict[str, Any], scope: str
) -> None:
    assert _allow(http, admin, ADMIN_IP, scope).status_code == 200

    for login in admin["every_login"]:
        assert _is_ip_blocked(http.get("/v1/review", headers=_from(OTHER_IP, login)))
        assert http.get("/v1/review", headers=_from(ADMIN_IP, login)).status_code == 200


def test_admin_cannot_lock_themselves_out(http: httpx.Client, admin: dict[str, Any]) -> None:
    path, headers = "/v1/network/ip-allowlist", _from(ADMIN_IP, admin["browser"])

    refused = _allow(http, admin, AGENT_IP, "all")
    assert refused.status_code == 409
    assert ADMIN_IP in refused.json()["detail"]
    assert http.get(path, headers=headers).json() == []  # nothing was saved

    own = _allow(http, admin, ADMIN_IP, "dashboard").json()["id"]
    office = _allow(http, admin, AGENT_IP, "dashboard")
    assert office.status_code == 200

    assert http.delete(f"{path}/{own}", headers=headers).status_code == 409
    r = http.patch(f"{path}/{own}", headers=headers, json={"is_enabled": False})
    assert r.status_code == 409
    assert len(http.get(path, headers=headers).json()) == 2

    # Fine once nothing else restricts the dashboard
    assert http.delete(f"{path}/{office.json()['id']}", headers=headers).status_code == 200
    assert http.delete(f"{path}/{own}", headers=headers).status_code == 200


# --- Email login -------------------------------------------------------------


def _new_email() -> str:
    return f"owner-{uuid.uuid4().hex}@example.com"


def _login(http: httpx.Client, email: str, password: str | None) -> httpx.Response:
    return http.post("/v1/auth/login", json={"email": email, "password": password})


@pytest.mark.skipif(
    os.environ.get("DEBUG", "").lower() == "true",
    reason="Debug mode allows email-only sign-in; the unit tests cover both modes",
)
def test_workspace_without_password_cannot_be_opened_by_email(http: httpx.Client) -> None:
    email = _new_email()
    r = http.post("/v1/workspaces/register", json={"name": "w", "admin_email": email})
    r.raise_for_status()
    key = _auth(r.json()["api_key"])

    for guess in ("anything-at-all", "", None):
        assert _login(http, email, guess).status_code == 401
    assert http.get("/v1/workspaces/me", headers=key).status_code == 200


def test_owner_can_set_a_first_password_but_not_replace_one(http: httpx.Client) -> None:
    email = _new_email()
    r = http.post("/v1/workspaces/register", json={"name": "w", "admin_email": email})
    r.raise_for_status()
    ws_id, key = r.json()["workspace_id"], _auth(r.json()["api_key"])
    assert http.get("/v1/auth/me", headers=key).json()["account"]["has_password"] is False

    body = {"new_password": "a-good-long-password"}
    assert http.post("/v1/auth/set-password", headers=_auth("junk"), json=body).status_code == 401
    r = http.post("/v1/auth/set-password", headers=key, json=body)
    assert r.status_code == 200
    assert r.json()["api_key"] is None  # the key does not change
    assert http.get("/v1/auth/me", headers=key).json()["account"]["has_password"] is True
    assert http.post("/v1/auth/set-password", headers=key, json=body).status_code == 409

    assert _login(http, email, "wrong-password").status_code == 401
    r = _login(http, email, body["new_password"])
    assert r.status_code == 200
    assert r.json()["workspace_id"] == ws_id


def test_email_capitals_do_not_open_someone_elses_account(http: httpx.Client) -> None:
    email = "Mixed-" + _new_email()
    password = uuid.uuid4().hex
    r = http.post("/v1/auth/register", json={"email": email, "password": password})
    r.raise_for_status()
    ws_id = r.json()["workspace_id"]

    for variant in (email, email.lower(), email.upper()):
        attempt = {"email": variant, "password": "strangers-password"}
        assert http.post("/v1/auth/register", json=attempt).status_code == 409
        assert (
            http.post(
                "/v1/workspaces/register", json={"name": "w", "admin_email": variant}
            ).status_code
            == 409
        )
        assert _login(http, variant, attempt["password"]).status_code == 401
        r = _login(http, variant, password)
        assert r.status_code == 200
        assert r.json()["workspace_id"] == ws_id
