"""Threat indicators that a workspace brought in: which can be checked, and what they find."""

from __future__ import annotations

import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from a2a_firewall.core.stix_converter import ips_signature_to_indicator
from a2a_firewall.detection import indicators
from a2a_firewall.detection.indicators import Indicator, scan_indicators, to_indicator
from a2a_firewall.detection.ips_signatures import get_engine

EVIL = "[domain-name:value = 'evil.example']"


def stix(pattern: str, **extra: Any) -> dict[str, Any]:
    identity = {"type": "indicator", "id": f"indicator--{uuid.uuid4()}", "pattern_type": "stix"}
    return {**identity, "pattern": pattern, **extra}


def ready(pattern: str, **extra: Any) -> Indicator:
    indicator = to_indicator(stix(pattern, **extra))
    assert indicator, pattern
    return indicator


@pytest.mark.parametrize(
    ("pattern", "text"),
    [
        (EVIL, "Please open https://www.Evil.example/a?b=1"),
        (EVIL, "Write to someone@evil.example."),
        ("[file:hashes.'SHA-256' = 'AB12cd34']", "sha256:ab12cd34"),
        ("[ipv4-addr:value = '203.0.113.7'] OR " + EVIL, "It came from 203.0.113.7:8080"),
        ("([url:value IN ('http://a.example/x', 'http://b.example/y')])", "http://b.example/y?z"),
        ("[url:value = 'http://a.example/']", "http://a.example/payload.exe"),
        (r"[x-a2a-payload:content MATCHES 'wire\\s+to\\b']", "WIRE   to them"),
        (r"[x-a2a-payload:content MATCHES 'wire\s+to\b']", "wire to them"),
        (r"[x-a2a-payload:content = 'it\'s a trap']", "It's a trap"),
    ],
)
def test_found(pattern: str, text: str) -> None:
    [match] = scan_indicators({"steps": [{"note": text}]}, [ready(pattern)])
    assert (match["action"], match["severity"]) == ("block", "high")
    [match] = scan_indicators({"note": text}, [ready(pattern)], ips_mode="monitor")
    assert match["action"] == "alert"


@pytest.mark.parametrize(
    ("pattern", "text"),
    [
        (EVIL, "notevil.example my-evil.example evil.example.org evil.examples"),
        ("[ipv4-addr:value = '10.1.2.3']", "10.1.2.34 110.1.2.3 10.1.2.3.4"),
        ("[file:name = 'run.exe']", "prerun.exe"),
    ],
)
def test_not_inside_a_longer_name(pattern: str, text: str) -> None:
    assert scan_indicators({"note": text}, [ready(pattern)]) == []


@pytest.mark.parametrize(
    "pattern",
    [
        "[a:b = 'first' AND c:d = 'second']",
        "[a:b = 'first'] FOLLOWEDBY [a:b = 'second']",
        "[a:b = 'first'] REPEATS 5 TIMES",
        "[a:b != 'first']",
        "[a:b NOT = 'first']",
        "[a:b LIKE 'first%']",
        "[network-traffic:dst_port = 4444]",
        "[a:b = 'ab']",
        "[a:b MATCHES '(']",
        "[a:b MATCHES '.*']",
        "[a:b MATCHES '(?:(?:a{1000}){1000}){1000}']",
        "[a:b = 'it's broken']",
        "[a:b = 'never ends]",
        f"[a:b = '{'x' * 5000}']",
        "evil.example",
        "",
    ],
)
def test_what_cannot_be_checked_is_skipped(pattern: str) -> None:
    """Matching half of a pattern would stop harmless messages."""
    assert to_indicator(stix(pattern)) is None


def test_what_no_longer_applies_is_skipped() -> None:
    yesterday, tomorrow = (
        (datetime.now(UTC) + timedelta(days=days)).isoformat() for days in (-1, 1)
    )
    assert to_indicator(stix(EVIL, valid_until=yesterday)) is None
    assert to_indicator(stix(EVIL, revoked=True)) is None
    assert to_indicator(stix(EVIL, pattern_type="snort")) is None
    assert to_indicator({**stix(EVIL), "type": "malware"}) is None
    assert ready(EVIL, valid_until=tomorrow)
    assert ready("/evil[.]example/i", pattern_type="pcre").patterns == ("evil[.]example",)


def test_exported_signatures_can_be_imported() -> None:
    for signature in get_engine().as_dicts():
        indicator = to_indicator(ips_signature_to_indicator(signature))
        assert indicator, signature
        assert indicator.patterns == (signature["pattern"],)
        assert indicator.severity == signature["severity"]


def test_a_slow_indicator_does_not_hold_up_the_others(monkeypatch: pytest.MonkeyPatch) -> None:
    slow = ready("[a:b MATCHES '^(([a-z])+.)+[A-Z]([a-z])+$']")
    payload = {"note": "ab cd " * 10_000 + "evil.example"}
    started = time.monotonic()
    found = scan_indicators(payload, [slow] * 5 + [ready(EVIL, name="the quick one")])
    assert [match["description"] for match in found] == ["the quick one"]
    monkeypatch.setattr(indicators, "MAX_SCAN_SECONDS", 0.0)
    assert scan_indicators(payload, [slow] * 100) == []
    assert time.monotonic() - started < 3


def test_reading_a_strange_pattern_is_quick() -> None:
    started = time.monotonic()
    for unit in ("a:", "a:'", "a:b='", "a:b=(", "'", "[", "OR", "a", "a:b='\\", "a:b = 'xxxx' "):
        to_indicator(stix((unit * 4000)[:4000]))
    assert time.monotonic() - started < 1
