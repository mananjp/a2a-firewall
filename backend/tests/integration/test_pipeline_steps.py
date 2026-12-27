"""The dashboard shows what each check really did with a message, and when.

They need TEST_DATABASE_URL + TEST_BACKEND_URL and auto-skip without them.
"""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import httpx
import pytest

from tests.integration.team import BACKEND_URL, NEEDS_SERVER
from tests.integration.test_log_only import INJECTION, Pilot

pytestmark = NEEDS_SERVER

ALL_CHECKS = ["rate_limit", "identity", "preflight", "schema", "permissions", "rules", "groq"]


@pytest.fixture
def pilot() -> Iterator[Pilot]:
    with httpx.Client(base_url=BACKEND_URL, timeout=60) as client:
        p = Pilot(client)
        p.mode("enforce")
        yield p


def steps(p: Pilot, sent: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """The checks of the newest message, by name, in the order they ran."""
    newest = p.call("GET", "/v1/tasks?limit=1")[0]
    assert newest["id"] == sent["task_id"]
    assert p.call("GET", f"/v1/tasks/{newest['id']}")["steps"] == newest["steps"]
    return {s["check"]: s for s in newest["steps"]}


def test_a_message_that_passes_shows_every_check(pilot: Pilot) -> None:
    pilot.permit("planner", "payer")
    ran = steps(pilot, pilot.send())
    assert list(ran) == ALL_CHECKS
    assert not any(s["found"] for s in ran.values())
    assert ran["identity"]["attributes"]["signed"] is False
    assert ran["rate_limit"]["duration_ms"] is None  # not measured
    assert ran["rules"]["duration_ms"] >= 0


def test_the_checks_end_where_the_message_was_blocked(pilot: Pilot) -> None:
    ran = steps(pilot, pilot.send())
    assert list(ran) == ALL_CHECKS[:5]
    assert [name for name, s in ran.items() if s["found"]] == ["permissions"]


def test_an_attack_is_shown_at_the_check_that_found_it(pilot: Pilot) -> None:
    pilot.permit("planner", "payer")
    sent = pilot.send(pilot.message(payload={"note": INJECTION}))
    assert sent["decision"] != "allow"
    found = {name for name, s in steps(pilot, sent).items() if s["found"]}
    assert found and found <= {"rules", "ips_signatures", "groq"}


def test_personal_data_is_a_step_of_its_own(pilot: Pilot) -> None:
    pilot.permit("planner", "payer")
    sent = pilot.send(pilot.message(payload={"note": "Card 4111 1111 1111 1111"}))
    ran = steps(pilot, sent)
    assert ran["pii_scan"]["found"] and not ran["permissions"]["found"]


def test_an_unsigned_message_is_not_called_signed(pilot: Pilot) -> None:
    pilot.permit("planner", "payer")
    pilot.send()
    event = pilot.call("GET", "/v1/telemetry/events?limit=1")[0]
    assert event["signature_valid"] is None
    assert event["event_type"] == "a2a.inspection"


def test_times_are_right_wherever_the_server_runs(pilot: Pilot) -> None:
    pilot.permit("planner", "payer")
    pilot.send()
    for path in ("/v1/tasks?limit=1", "/v1/telemetry/events?limit=1"):
        written = datetime.fromisoformat(pilot.call("GET", path)[0]["created_at"])
        assert abs((datetime.now(UTC) - written).total_seconds()) < 60, path
