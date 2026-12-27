"""Threat indicators of a workspace, and feeds from one workspace to another.

They need TEST_DATABASE_URL + TEST_BACKEND_URL and auto-skip without them. The feeds
are fetched here instead of by the server, which refuses addresses on this machine.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import httpx
import pytest

from a2a_firewall.core import threat_intel_consumer
from a2a_firewall.core.byok_crypto import encrypt_api_key
from a2a_firewall.core.config import settings
from a2a_firewall.core.threat_intel_consumer import FeedError, poll_feed
from a2a_firewall.db.database import AsyncSessionLocal
from a2a_firewall.db.models import ThreatFeed, Workspace
from tests.integration.team import BACKEND_URL, NEEDS_SERVER, Team, bearer
from tests.integration.test_retention import USES_TEST_DATABASE, in_database

pytestmark = [*NEEDS_SERVER, USES_TEST_DATABASE]

OBJECTS = "/v1/taxii/collections/threat-intel/objects"


@pytest.fixture
def http() -> Iterator[httpx.Client]:
    with httpx.Client(base_url=BACKEND_URL, timeout=60) as client:
        yield client


def new_indicator(host: str, **extra: Any) -> dict[str, Any]:
    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": f"indicator--{uuid.uuid4()}",
        "name": f"Contact with {host}",
        "pattern_type": "stix",
        "pattern": f"[domain-name:value = '{host}']",
        **extra,
    }


class Customer(Team):
    """A workspace with two agents that may talk to each other."""

    def __init__(self, http: httpx.Client) -> None:
        super().__init__(http)
        self.call("PATCH", "/v1/workspaces/me", default_deny=False)
        self.a, self.b = (self.call("POST", "/v1/agents", name=name) for name in ("a", "b"))

    def call(self, method: str, path: str, **body: Any) -> Any:
        r = self.http.request(method, path, headers=self.key, json=body or None)
        assert r.status_code < 300, r.text
        return r.json()

    def add(self, *indicators: dict[str, Any]) -> dict[str, Any]:
        return self.call("POST", OBJECTS, objects=indicators)

    def send(self, host: str) -> tuple[str, list[str]]:
        """What happens to a message that mentions a host."""
        r = self.http.post(
            "/v1/firewall/inspect",
            headers=bearer(self.a["api_key"]),
            json={
                "task_id": str(uuid.uuid4()),
                "receiver_agent_id": self.b["agent_id"],
                "task_type": "research",
                "payload": {"note": f"Please read https://{host}/report"},
            },
        )
        assert r.status_code == 200, r.text
        return r.json()["decision"], [v["violation_type"] for v in r.json()["violations"]]

    def own_signatures(self) -> dict[str, int]:
        found = self.call("GET", "/v1/ips/signatures")
        return {s["description"]: s["hit_count"] for s in found if s["id"].startswith("EXT-")}


def test_indicators_only_apply_to_the_workspace_that_added_them(http: httpx.Client) -> None:
    mine, other = Customer(http), Customer(http)
    host = f"{uuid.uuid4().hex}.example"
    assert mine.send(host)[0] == "allow"

    result = mine.add(new_indicator(host), new_indicator("x", pattern="[a:b LIKE 'x%']"))
    assert (result["success_count"], result["ips_signatures_created"]) == (2, 1)

    decision, violations = mine.send(host)
    assert (decision, violations) == ("review", ["ips_signature_external_threat"])
    assert mine.send(host)[0] == "review"
    assert other.send(host)[0] == "allow"

    assert mine.own_signatures() == {f"Contact with {host}": 2}
    assert other.own_signatures() == {}
    for team, count in ((mine, 1), (other, 0)):
        signatures = team.call("GET", "/v1/taxii/status")["ips_integration"]
        assert signatures["external_signatures"] == count
        exported = team.call("GET", "/v1/taxii/export/ips-signatures")["objects"]
        assert sum(host in str(stix) for stix in exported) == count


def test_ways_to_add_that_are_refused(http: httpx.Client) -> None:
    team = Customer(http)
    broken = [
        {**new_indicator("a.example"), "id": 5},
        {**new_indicator("b.example"), "name": "\0"},
        new_indicator("c.example"),
    ]
    result = team.add(*broken)
    assert (result["status"], result["failure_count"]) == ("partial", 2)
    r = http.post(
        "/v1/taxii/collections/violations/objects", headers=team.key, json={"objects": broken}
    )
    assert r.status_code == 403


def test_reading_a_collection_page_by_page(http: httpx.Client) -> None:
    team = Customer(http)
    added = [new_indicator(f"host{i}.example") for i in range(5)]
    for indicator in added:
        team.add(indicator)
    taxii = {**team.key, "Accept": "application/taxii+json;version=2.1"}

    def read(**params: Any) -> tuple[list[str], str | None, httpx.Headers]:
        r = http.get(f"{OBJECTS}/", headers=taxii, params={"limit": 2, **params})
        assert r.status_code == 200, r.text
        return [o["id"] for o in r.json()["objects"]], r.json().get("next"), r.headers

    ids = [indicator["id"] for indicator in added]
    first, go_on, headers = read()
    second, go_on_again, _ = read(next=go_on)
    last, end, _ = read(next=go_on_again)
    assert (first, second, last, end) == (ids[:2], ids[2:4], ids[4:], None)
    assert read(added_after=headers["X-TAXII-Date-Added-Last"])[0] == ids[2:4]
    assert read(added_after=headers["X-TAXII-Date-Added-First"])[0] == ids[1:3]

    newest = http.get(OBJECTS, headers=team.key, params={"limit": 2}).json()["objects"]
    assert [o["id"] for o in newest] == [ids[4], ids[3]]
    team.add({**added[0], "name": "A newer version"})
    [stix] = team.call("GET", f"{OBJECTS}/{ids[0]}")["objects"]
    assert stix["name"] == "A newer version"


@pytest.fixture
def from_here(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "ALLOW_PRIVATE_URLS", True)


def subscribe(customer: Customer, publisher: Team) -> str:
    """Connect a customer to the collection of another workspace."""

    async def work() -> str:
        async with AsyncSessionLocal() as db:
            feed = ThreatFeed(
                workspace_id=uuid.UUID(customer.id),
                name="partner",
                taxii_url=f"{BACKEND_URL}/v1/taxii/",
                api_root="",
                collection_id="threat-intel",
                auth_type="bearer",
                auth_credentials=encrypt_api_key(publisher.key["Authorization"].split()[1]),
            )
            db.add(feed)
            await db.commit()
            return str(feed.id)

    return in_database(work)


def fetch(customer: Customer, feed_id: str) -> dict[str, Any]:
    async def work() -> dict[str, Any]:
        async with AsyncSessionLocal() as db:
            feed = await db.get(ThreatFeed, uuid.UUID(feed_id))
            workspace = await db.get(Workspace, uuid.UUID(customer.id))
            assert feed and workspace
            return await poll_feed(db, workspace, feed)

    result = in_database(work)
    # The server looks again when a feed changes. It cannot know that this test fetched it.
    customer.call("PATCH", f"/v1/taxii/feeds/{feed_id}", name="partner")
    return result


@pytest.mark.usefixtures("from_here")
def test_a_feed_from_beginning_to_end(http: httpx.Client) -> None:
    publisher, customer = Customer(http), Customer(http)
    kept, revoked = (new_indicator(f"{uuid.uuid4().hex}.example") for _ in range(2))
    kept_host, revoked_host = (i["name"].split()[-1] for i in (kept, revoked))
    publisher.add(kept, revoked, new_indicator("x", pattern="[a:b LIKE 'x%']"))
    feed_id = subscribe(customer, publisher)

    result = fetch(customer, feed_id)
    assert result["status"] == "success"
    assert (result["indicators_found"], result["signatures_created"]) == (3, 2)
    assert customer.send(kept_host)[0] == customer.send(revoked_host)[0] == "review"

    publisher.add({**revoked, "revoked": True})
    assert fetch(customer, feed_id)["signatures_created"] == 0
    assert customer.send(revoked_host)[0] == "allow"
    assert customer.send(kept_host)[0] == "review"
    assert fetch(customer, feed_id)["status"] == "empty"

    path = f"/v1/taxii/feeds/{feed_id}"
    customer.call("PATCH", path, enabled=False)
    assert customer.send(kept_host)[0] == "allow"
    customer.call("PATCH", path, enabled=True)
    assert customer.send(kept_host)[0] == "review"

    [feed] = customer.call("GET", "/v1/taxii/feeds")
    assert (feed["last_poll_status"], feed["objects_received"]) == ("empty", 4)
    assert publisher.key["Authorization"].split()[1] not in str(feed)

    customer.call("DELETE", path)
    assert customer.send(kept_host)[0] == "allow"
    assert customer.own_signatures() == {}
    assert customer.call("GET", f"{OBJECTS}?limit=5")["objects"] == []
    assert publisher.send(kept_host)[0] == "review"


@pytest.mark.usefixtures("from_here")
def test_a_feed_that_fails_says_why(http: httpx.Client) -> None:
    customer, publisher = Customer(http), Customer(http)
    publisher.key = bearer("a2a_wrong")
    feed_id = subscribe(customer, publisher)
    with pytest.raises(FeedError, match="The server answered 401"):
        fetch(customer, feed_id)
    [feed] = customer.call("GET", "/v1/taxii/feeds")
    assert feed["last_poll_status"] == "error: The server answered 401"
    assert feed["last_polled_at"]

    # The server itself does not call addresses on this machine
    r = http.post(f"/v1/taxii/feeds/{feed_id}/poll", headers=customer.key)
    assert r.status_code == 502


@pytest.mark.usefixtures("from_here")
def test_two_servers_do_not_fetch_the_same_feed_twice(http: httpx.Client) -> None:
    customer, publisher = Customer(http), Customer(http)
    publisher.add(new_indicator("evil.example"))
    feed_id = uuid.UUID(subscribe(customer, publisher))

    async def both() -> None:
        for _ in range(2):  # the second one still thinks that it was never fetched
            await threat_intel_consumer._poll_in_background(feed_id, None)

    in_database(both)
    [feed] = customer.call("GET", "/v1/taxii/feeds")
    assert (feed["last_poll_status"], feed["objects_received"]) == ("success", 1)
    [entry] = customer.call("GET", "/v1/audit/logs?action=threat_feed.polled")["logs"]
    assert entry["actor_type"] == "system"


def test_feeds_that_are_refused(http: httpx.Client) -> None:
    team = Customer(http)
    feed = {"name": "f", "taxii_url": "https://t.example", "collection_id": "c", "enabled": False}

    def create(**changes: Any) -> httpx.Response:
        return http.post("/v1/taxii/feeds", headers=team.key, json={**feed, **changes})

    r = create(taxii_url="https://10.0.0.5")
    assert r.status_code == 400
    assert "not a public address" in r.json()["detail"]
    assert create(poll_interval_minutes=1).status_code == 422
    assert create(auth_type="api_key").status_code == 422
    assert [create().status_code for _ in range(11)] == [200] * 10 + [400]
    for method, path in (("DELETE", ""), ("PATCH", ""), ("POST", "/poll")):
        r = http.request(
            method, f"/v1/taxii/feeds/{uuid.uuid4()}{path}", headers=team.key, json={"name": "g"}
        )
        assert r.status_code == 404
