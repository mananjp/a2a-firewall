"""Addresses and schemas come from customers. They must not lead the server into its own
network, and must not keep it busy."""

from __future__ import annotations

import http.server
import threading
import time
from collections.abc import Iterator
from typing import Any

import httpx
import pytest

from a2a_firewall.core import network_security
from a2a_firewall.core.config import settings
from a2a_firewall.core.network_security import (
    is_public_address,
    outbound_transport,
    validate_outbound_url,
)
from a2a_firewall.detection import customer_patterns
from a2a_firewall.detection.customer_patterns import compile_pattern
from a2a_firewall.detection.layer1_schema import _problem, schema_problem


@pytest.fixture
def local_server() -> Iterator[tuple[str, list[str]]]:
    """A server on this machine, and the paths that were requested from it."""
    requested: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            requested.append(f"{self.headers['Host'].split(':')[0]}{self.path}")
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"type": "object"}')

        def log_message(self, *args: Any) -> None:
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://localhost:{server.server_port}", requested
    server.shutdown()


@pytest.mark.parametrize(
    "address",
    ["127.0.0.1", "10.1.2.3", "172.20.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1"]
    + ["0.0.0.0", "224.0.0.1", "::1", "fe80::1", "fd00::1", "::ffff:127.0.0.1"]
    + ["64:ff9b::a9fe:a9fe", "2002:7f00:1::"],
)
def test_internal_addresses(address: str) -> None:
    assert not is_public_address(address)


def test_public_addresses() -> None:
    assert is_public_address("8.8.8.8") and is_public_address("2606:4700:4700::1111")


@pytest.mark.parametrize(
    ("url", "allowed", "allowed_at_home"),
    [
        ("https://api.example.com/v1/chat/completions", True, True),
        ("http://api.example.com/v1", False, True),
        ("http://ollama:11434/v1/chat/completions", False, True),
        ("https://localhost./x", False, True),
        ("https://10.0.0.5/x", False, True),
        ("https://key@api.example.com/", False, False),
        ("https://api.example.com:99999/", False, False),
        ("file:///etc/passwd", False, False),
        ("", False, False),
    ],
)
def test_outbound_urls(
    monkeypatch: pytest.MonkeyPatch, url: str, allowed: bool, allowed_at_home: bool
) -> None:
    monkeypatch.setattr(settings, "DEBUG", False)
    for private, expected in ((False, allowed), (True, allowed_at_home)):
        monkeypatch.setattr(settings, "ALLOW_PRIVATE_URLS", private)
        ok, reason = validate_outbound_url(url)
        assert ok is expected
        assert bool(reason) is not expected


async def test_a_name_that_leads_inside_is_not_contacted(
    monkeypatch: pytest.MonkeyPatch, local_server: tuple[str, list[str]]
) -> None:
    url, requested = local_server

    async def get() -> int:
        async with httpx.AsyncClient(transport=outbound_transport()) as client:
            return (await client.get(f"{url}/internal")).status_code

    monkeypatch.setattr(settings, "ALLOW_PRIVATE_URLS", False)
    with pytest.raises(httpx.ConnectError, match="not a public address"):
        await get()
    assert requested == []
    # The same connection works when the address is fine, and keeps the name it was asked for
    monkeypatch.setattr(network_security, "is_public_address", lambda _: True)
    assert await get() == 200
    monkeypatch.setattr(settings, "ALLOW_PRIVATE_URLS", True)
    assert await get() == 200
    assert requested == ["localhost/internal"] * 2


def test_a_schema_is_never_downloaded(local_server: tuple[str, list[str]]) -> None:
    url, requested = local_server
    for schema in ({"$ref": f"{url}/s"}, {"properties": {"a": {"$ref": f"{url}/s#/x"}}}):
        assert "contain everything itself" in str(schema_problem(schema))
        assert "cannot be used" in str(_problem(schema, {"a": 1}))
    assert requested == []


@pytest.mark.parametrize(
    "schema",
    [{"type": "nonsense"}, {"properties": {"a": {"pattern": "("}}}, {"enum": ["x" * 100_000]}],
)
def test_an_unusable_schema_is_refused(schema: dict[str, Any]) -> None:
    assert schema_problem(schema)


def test_schemas_still_work() -> None:
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$defs": {"code": {"type": "string", "pattern": "^(?!X)[A-Z]{2}-\\d+$"}},
        "properties": {
            "code": {"$ref": "#/$defs/code"},
            "tags": {"type": "array", "uniqueItems": True},
        },
        "patternProperties": {"^x-": {"type": "integer"}},
        "additionalProperties": False,
        "required": ["code"],
    }
    assert schema_problem(schema) is None
    assert _problem(schema, {"code": "AB-1", "tags": [1, "1", {"a": 1}], "x-n": 3}) is None
    for payload in (
        {},
        {"code": "ab-1"},
        {"code": "XB-1"},
        {"code": "AB-1", "tags": [{"a": 1, "b": 2}, {"b": 2, "a": 1}]},
        {"code": "AB-1", "x-n": "3"},
        {"code": "AB-1", "other": 1},
    ):
        assert _problem(schema, payload), payload


@pytest.mark.parametrize(
    "pattern",
    ["(?:(?:a{1000}){1000}){1000}", "a{1000000}", "(?:" * 30 + "a" + ")+" * 30]
    + ["(?i)(?x)a{1 000 000}", "(" * 3000 + "a" + ")" * 3000],
)
def test_a_pattern_that_would_take_all_memory_is_refused(pattern: str) -> None:
    started = time.monotonic()
    with pytest.raises(ValueError, match="too complicated|not a valid"):
        compile_pattern(pattern)
    for schema, payload in (
        ({"pattern": pattern}, "aaaa"),
        ({"patternProperties": {pattern: {}}}, {"aaaa": 1}),
    ):
        assert schema_problem(schema)
        assert "cannot be used" in str(_problem(schema, payload))
    assert time.monotonic() - started < 3


def test_the_memory_for_all_patterns_together_is_limited() -> None:
    for i in range(30):
        assert compile_pattern(f"[a-f]{{4000}}{i}").search("a" * 4000 + str(i))
    assert sum(parts for _, parts in customer_patterns._kept.values()) <= 200_000


def test_a_property_can_be_called_pattern() -> None:
    schema = {"properties": {"pattern": {"type": "string"}, "$ref": {"type": "string"}}}
    assert schema_problem(schema) is None
    assert _problem(schema, {"pattern": "(", "$ref": "x"}) is None


def test_a_slow_schema_is_given_up() -> None:
    twice: dict[str, Any] = {
        f"d{i}": {"anyOf": [{"$ref": f"#/$defs/d{i + 1}"}] * 2} for i in range(40)
    }
    slow = "^(([a-z])+.)+[A-Z]([a-z])+$"
    for schema, payload in (
        ({"$defs": twice | {"d40": False}, "$ref": "#/$defs/d0"}, {}),
        ({"items": {"pattern": slow}}, ["a" * 40] * 1000),
        ({"patternProperties": {slow: {}}, "additionalProperties": False}, {"a" * 5000: 1}),
        ({"uniqueItems": True, "items": {"type": "null"}}, [1, "a", None] * 10_000),
    ):
        started = time.monotonic()
        assert _problem(schema, payload)
        assert time.monotonic() - started < 3
