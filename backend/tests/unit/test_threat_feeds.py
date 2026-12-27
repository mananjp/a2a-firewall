"""Fetching a TAXII feed, from a server on this machine."""

from __future__ import annotations

import asyncio
import base64
import http.server
import json
import threading
import uuid
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, MagicMock
from urllib.parse import parse_qs, urlsplit

import pytest

from a2a_firewall.core import threat_intel_consumer
from a2a_firewall.core.byok_crypto import encrypt_api_key
from a2a_firewall.core.config import settings
from a2a_firewall.core.threat_intel_consumer import FeedError, fetch_objects, objects_url
from a2a_firewall.db.models import ThreatFeed

Answer = tuple[int, Any, dict[str, str]]


class TaxiiServer:
    """Has some objects, and hands them out in pages of two."""

    def __init__(self) -> None:
        self.objects = [
            {"type": "indicator", "id": f"indicator--{i}", "added": f"2026-01-01T00:00:0{i}Z"}
            for i in range(5)
        ]
        self.requests: list[tuple[str, dict[str, str], str | None]] = []
        self.answer: Callable[[dict[str, str]], Answer] = self.page

    def page(self, params: dict[str, str], with_next: bool = True) -> Answer:
        new = [o for o in self.objects if o["added"] > params.get("added_after", "")]
        start = int(params.get("next", 0))
        found = new[start : start + 2]
        body: dict[str, Any] = {"objects": found} if found else {}
        if start + 2 < len(new):
            body |= {"more": True} | ({"next": str(start + 2)} if with_next else {})
        return 200, body, {"X-TAXII-Date-Added-Last": found[-1]["added"]} if found else {}


@pytest.fixture
def server(monkeypatch: pytest.MonkeyPatch) -> Iterator[TaxiiServer]:
    monkeypatch.setattr(settings, "ALLOW_PRIVATE_URLS", True)
    taxii = TaxiiServer()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            url = urlsplit(self.path)
            params = {name: values[0] for name, values in parse_qs(url.query).items()}
            taxii.requests.append((url.path, params, self.headers["Authorization"]))
            status, body, headers = taxii.answer(params)
            self.send_response(status)
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body if isinstance(body, bytes) else json.dumps(body).encode())

        def log_message(self, *args: Any) -> None:
            pass

    httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    taxii.url = f"http://127.0.0.1:{httpd.server_port}"  # type: ignore[attr-defined]
    yield taxii
    httpd.shutdown()


def feed(server: Any, **fields: Any) -> ThreatFeed:
    return ThreatFeed(
        taxii_url=server.url, api_root="api1", collection_id="col 1", auth_type="none", **fields
    )


@pytest.mark.parametrize("with_next", [True, False])
async def test_all_pages_and_then_only_what_is_new(server: TaxiiServer, with_next: bool) -> None:
    server.answer = lambda params: server.page(params, with_next)
    subscribed = feed(server)
    objects, subscribed.added_after, complete = await fetch_objects(subscribed)
    assert (objects, complete) == (server.objects, True)
    assert server.requests[0][0] == "/api1/collections/col%201/objects/"
    assert server.requests[0][1]["match[type]"] == "indicator"

    objects, subscribed.added_after, complete = await fetch_objects(subscribed)
    assert (objects, complete) == ([], True)
    server.objects.append({"type": "indicator", "id": "new", "added": "2099-01-01T00:00:00Z"})
    objects, _, _ = await fetch_objects(subscribed)
    assert [o["id"] for o in objects] == ["new"]


async def test_a_big_feed_is_fetched_in_several_goes(
    server: TaxiiServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(threat_intel_consumer, "MAX_OBJECTS", 2)
    subscribed = feed(server)
    got = []
    for expected in (False, False, True):
        objects, subscribed.added_after, complete = await fetch_objects(subscribed)
        got += objects
        assert complete is expected
    assert got == server.objects
    # A server that ignores the date would otherwise be asked every minute, forever
    server.answer = lambda params: server.page({**params, "added_after": ""})
    _, subscribed.added_after, _ = await fetch_objects(subscribed)
    assert (await fetch_objects(subscribed))[2] is True


@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        ((401, {}, {}), "The server answered 401"),
        ((302, {}, {"Location": "http://127.0.0.1:1/"}), "The server answered 302"),
        ((200, b"<html>", {}), "not in the TAXII 2.1 format"),
        ((200, b"[" * 100_000, {}), "not in the TAXII 2.1 format"),
        ((200, [], {}), "not in the TAXII 2.1 format"),
        ((200, b" " * 2000, {}), "too much at once"),
        ((200, {"objects": [{}], "more": True}, {}), "does not say how to get the rest"),
    ],
)
async def test_problems_are_explained(
    server: TaxiiServer, monkeypatch: pytest.MonkeyPatch, answer: Answer, reason: str
) -> None:
    if "too much" in reason:
        monkeypatch.setattr(settings, "TAXII_MAX_CONTENT_LENGTH", 1000)
    server.answer = lambda params: answer
    with pytest.raises(FeedError, match=reason):
        await fetch_objects(feed(server))


async def test_a_server_that_is_down_or_internal(
    server: TaxiiServer, monkeypatch: pytest.MonkeyPatch
) -> None:
    subscribed = feed(server)
    subscribed.taxii_url = "http://127.0.0.1:1"
    with pytest.raises(FeedError, match="cannot be reached"):
        await fetch_objects(subscribed)
    monkeypatch.setattr(settings, "ALLOW_PRIVATE_URLS", False)
    monkeypatch.setattr(settings, "DEBUG", True)
    with pytest.raises(FeedError, match="not a public address"):
        await fetch_objects(feed(server))
    assert server.requests == []


async def test_credentials_are_sent_the_way_the_feed_wants_them(server: TaxiiServer) -> None:
    basic = base64.b64encode(b"user:pass").decode()
    for auth_type, secret, sent in (
        ("none", "user:pass", None),
        ("basic", "user:pass", f"Basic {basic}"),
        ("bearer", "token", "Bearer token"),
    ):
        subscribed = feed(server, auth_credentials=encrypt_api_key(secret))
        subscribed.auth_type = auth_type
        await fetch_objects(subscribed)
        assert server.requests[-1][2] == sent
    with pytest.raises(FeedError, match="credentials cannot be read"):
        await fetch_objects(feed(server, auth_credentials="from another installation"))


@pytest.mark.parametrize(
    ("server_url", "api_root", "expected"),
    [
        ("https://t.example", "api1", "https://t.example/api1"),
        ("https://t.example/taxii/", "api1/", "https://t.example/taxii/api1"),
        ("https://t.example/taxii", "/api1", "https://t.example/api1"),
        ("https://t.example/taxii2/", "https://t.example/api1/", "https://t.example/api1"),
        ("https://t.example/api1/", "", "https://t.example/api1"),
    ],
)
def test_where_the_objects_are(server_url: str, api_root: str, expected: str) -> None:
    assert objects_url(server_url, api_root, "c/1") == f"{expected}/collections/c%2F1/objects/"


@pytest.mark.parametrize(
    "url", ["", "ftp://t.example", "https://10.0.0.1", "https://[x", "t.example"]
)
def test_addresses_that_are_refused(url: str) -> None:
    with pytest.raises(FeedError):
        objects_url(url, "api1", "c")


async def test_which_feeds_are_due(monkeypatch: pytest.MonkeyPatch) -> None:
    now = datetime.now(UTC)
    feeds = {
        "new": (None, None, 60),
        "late": (now - timedelta(minutes=70), "success", 60),
        "failed, late": (now - timedelta(minutes=16), "error: ...", 15),
        "has more": (now - timedelta(minutes=2), "partial", 60),
        "in 20 minutes": (now - timedelta(minutes=40), "success", 60),
        "tomorrow": (now, "empty", 24 * 60),
    }
    fetched = []

    async def fetch(feed_id: Any, last_polled_at: datetime | None) -> None:
        fetched.append(feed_id)

    db = AsyncMock()
    db.__aenter__.return_value = db
    monkeypatch.setattr(threat_intel_consumer, "AsyncSessionLocal", lambda: db)
    monkeypatch.setattr(threat_intel_consumer, "_poll_in_background", fetch)

    async def check(*names: str) -> timedelta:
        fetched.clear()
        rows = [(name, *feeds[name]) for name in names]
        db.execute.return_value = MagicMock(all=lambda: rows)
        return await threat_intel_consumer.poll_due_feeds()

    assert await check(*feeds) == timedelta(minutes=1)
    assert fetched == ["new", "late", "failed, late", "has more"]
    assert timedelta(minutes=19) < await check("in 20 minutes", "tomorrow") < timedelta(minutes=21)
    assert await check("tomorrow") == await check() == timedelta(hours=1)
    assert fetched == []


async def test_a_change_wakes_the_scheduler(monkeypatch: pytest.MonkeyPatch) -> None:
    checked = asyncio.Event()

    async def check() -> timedelta:
        checked.set()
        raise RuntimeError("the database is away")  # must not end the scheduler

    monkeypatch.setattr(threat_intel_consumer, "SETTLE_SECONDS", 0)
    monkeypatch.setattr(threat_intel_consumer, "poll_due_feeds", check)
    task = asyncio.create_task(threat_intel_consumer.run_feed_polling())
    try:
        await asyncio.sleep(0.05)
        assert not checked.is_set()  # the first check waits until the server has settled
        for _ in range(2):
            checked.clear()
            threat_intel_consumer.feeds_changed(uuid.uuid4())
            await asyncio.wait_for(checked.wait(), 5)
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
