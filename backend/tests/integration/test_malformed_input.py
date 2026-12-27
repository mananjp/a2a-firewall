"""Whatever a caller sends, the answer says what is wrong instead of "Internal Server Error".

It needs TEST_DATABASE_URL + TEST_BACKEND_URL and auto-skips without them.
"""

from __future__ import annotations

import re
import uuid
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import httpx

from a2a_firewall.main import app
from tests.integration.team import BACKEND_URL, NEEDS_SERVER, bearer

pytestmark = NEEDS_SERVER

SPEC = app.openapi()
SKIPPED = {
    "/v1/soc/alerts/stream",  # never ends
    "/v1/billing/subscribe",  # 503 without a payment provider
    "/v1/auth/oauth/github/callback",  # 501 without GitHub
}


def _sample(schema: dict[str, Any], optional: bool) -> Any:
    """Something of the right type, with "nope" for every text."""
    if "$ref" in schema:
        return _sample(SPEC["components"]["schemas"][schema["$ref"].split("/")[-1]], optional)
    if "anyOf" in schema:
        return _sample(schema["anyOf"][0], optional)
    if "enum" in schema:
        return schema["enum"][0]
    kind = schema.get("type")
    if kind == "object":
        required = schema.get("required", [])
        fields = schema.get("properties", {}).items()
        return {name: _sample(s, optional) for name, s in fields if optional or name in required}
    if kind == "array":
        return [_sample(schema.get("items", {}), optional)]
    if kind in ("integer", "number"):
        return schema.get("minimum", 1)
    if kind == "boolean":
        return False
    return "nope"


def _requests(operation: dict[str, Any], path: str) -> list[tuple[str, dict[str, str], Any]]:
    """The path, query and body of every attempt."""
    body = operation.get("requestBody", {}).get("content", {}).get("application/json")
    bodies = [_sample(body["schema"], optional) for optional in (False, True)] if body else [None]
    if bodies[0] == bodies[-1]:
        bodies = bodies[:1]
    query = {p["name"]: "nope" for p in operation.get("parameters", []) if p["in"] == "query"}
    values = ("nope", str(uuid.uuid4())) if "{" in path else ("",)
    return [
        (re.sub(r"\{[^}]+\}", value, path), params, body)
        for value in values
        for params in (({}, query) if query else ({},))
        for body in bodies
    ]


def test_no_route_fails_on_malformed_input() -> None:
    def attempt(route: tuple[str, str, dict[str, Any]]) -> list[str]:
        path, method, operation = route
        failed = []
        with httpx.Client(base_url=BACKEND_URL, timeout=60) as http:
            new = {"name": "Malformed", "admin_email": f"{uuid.uuid4().hex}@example.com"}
            # One for each route, because some of them replace the key or close the account
            key = bearer(http.post("/v1/workspaces/register", json=new).json()["api_key"])
            for url, params, body in _requests(operation, path):
                r = http.request(method, url, headers=key, params=params, json=body)
                if r.status_code >= 500:
                    failed.append(f"{r.status_code} {method.upper()} {url} {params} {body}")
        return failed

    routes = [
        (path, method, operation)
        for path, operations in SPEC["paths"].items()
        for method, operation in operations.items()
        if path not in SKIPPED
    ]
    assert len(routes) > 150
    assert set(SPEC["paths"]) >= SKIPPED
    with ThreadPoolExecutor(4) as pool:
        assert [line for lines in pool.map(attempt, routes) for line in lines] == []
