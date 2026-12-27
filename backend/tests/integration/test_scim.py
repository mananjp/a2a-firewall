"""What an identity provider such as Okta or Entra ID does with the SCIM routes.

They need TEST_DATABASE_URL + TEST_BACKEND_URL and auto-skip without them.
"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import httpx
import pytest

from tests.integration.team import BACKEND_URL, NEEDS_SERVER, Team, bearer

pytestmark = NEEDS_SERVER


class Provider:
    """An identity provider with its own token."""

    def __init__(self, http: httpx.Client) -> None:
        self.http, self.team = http, Team(http)
        token = http.post("/scim/v2/tokens", headers=self.team.owner, json={"name": "Okta"})
        self.key = bearer(token.json()["token"])
        self.domain = f"{uuid.uuid4().hex}.example.com"

    def call(self, method: str, path: str = "", **request: Any) -> httpx.Response:
        return self.http.request(method, f"/scim/v2/Users{path}", headers=self.key, **request)

    def add(self, name: str, **extra: Any) -> dict[str, Any]:
        r = self.call("POST", json={"userName": f"{name}@{self.domain}", **extra})
        assert r.status_code == 201, r.text
        return r.json()

    def names(self, **params: Any) -> tuple[list[str], int]:
        r = self.call("GET", params=params)
        assert r.status_code == 200, r.text
        found = [user["userName"].split("@")[0] for user in r.json()["Resources"]]
        return found, r.json()["totalResults"]


@pytest.fixture
def okta() -> Iterator[Provider]:
    with httpx.Client(base_url=BACKEND_URL, timeout=60) as http:
        yield Provider(http)


def test_reading_users_page_by_page(okta: Provider) -> None:
    for name in ("ann", "bob", "cat"):
        okta.add(name)
    assert okta.names(count=2) == (["ann", "bob"], 3)
    assert okta.names(count=2, startIndex=3) == (["cat"], 3)
    assert okta.names(count=0) == ([], 3)
    assert okta.names(count=-1, startIndex=-5) == ([], 3)


def test_only_the_user_that_was_asked_for(okta: Provider) -> None:
    for name in ("ann", "bob"):
        okta.add(name)
    assert okta.names(filter=f'userName eq "Bob@{okta.domain}"') == (["bob"], 1)
    assert okta.names(filter='username EQ "nobody"') == ([], 0)
    for unsupported in ('externalId eq "1"', 'userName sw "a"', "userName eq bob", "nonsense"):
        r = okta.call("GET", params={"filter": unsupported})
        assert r.status_code == 400
        assert r.json()["detail"]["scimType"] == "invalidFilter"


def test_changes_in_either_notation(okta: Provider) -> None:
    path = f"/{okta.add('ann', displayName='Ann', externalId=7)['id']}"

    def patch(**operation: Any) -> dict[str, Any]:
        r = okta.call("PATCH", path, json={"Operations": [{"op": "Replace", **operation}]})
        assert r.status_code == 200, r.text
        return r.json()

    assert patch(path="displayName", value="Ann B.")["displayName"] == "Ann B."
    assert patch(value={"displayName": "Ann C."})["displayName"] == "Ann C."
    assert patch(path="active", value="False")["active"] is False
    assert patch(value={"active": True})["active"] is True
    assert patch(path="roles", value=[{"value": "viewer"}])["roles"][0]["value"] == "viewer"
    assert patch(path="roles", value=[])["roles"][0]["value"] == "viewer"


@pytest.mark.parametrize(
    "body", [b"", b"nonsense", b"[]", b"{}", b'{"userName": 5}', b'{"emails": ["a"]}']
)
def test_malformed_users_are_refused(okta: Provider, body: bytes) -> None:
    r = okta.call("POST", content=body)
    assert r.status_code == 400
    assert r.json()["detail"]["status"] == "400"


def test_only_what_exists_is_advertised(okta: Provider) -> None:
    types = okta.http.get("/scim/v2/ResourceTypes").json()
    assert [t["id"] for t in types] == ["User"]
    for resource in types:
        assert okta.http.get(resource["endpoint"], headers=okta.key).status_code == 200
