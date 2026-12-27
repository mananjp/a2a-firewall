"""What the rules of the compliance packs do with a message."""

from __future__ import annotations

import uuid
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from a2a_firewall.detection.compliance_packs import COMPLIANCE_PACKS
from a2a_firewall.detection.layer3_rules import run_rules

PAYLOADS: dict[str, dict[str, Any]] = {
    "nothing": {"q": "Summarise the 2026 report", "order": 4539578763621487},
    "pan": {"q": "PAN ABCDE1234F"},
    "card": {"card": 4539578763621486},
    "aadhaar": {"q": "Aadhaar 2341 2341 2346"},
    "email": {"q": "Write to ann@example.com"},
    "phone": {"q": "Call back:\n+91 98765 43210"},
    "record": {"q": "MRN 1234567"},
    "ssn": {"q": "SSN 536-22-1234"},
    "diagnosis": {"q": "The patient has the diagnosis E11.9"},
    "iban": {"iban": "DE89370400440532013000"},
    "abroad": {"amount": "75000", "beneficiary_country": "SG"},
    "abroad by iban": {"amount": 75000, "to": "DE89370400440532013000"},
    "abroad, small": {"amount": 100, "beneficiary_country": "SG"},
    "within India": {"amount": 75000, "country": "India"},
    "no amount": {"amount": "all of it", "beneficiary_country": "SG"},
}

# What each pack stops. Everything else passes.
STOPPED = {
    "RBI": {"pan": "block", "card": "block", "abroad": "review", "abroad by iban": "review"},
    "DPDP": {"pan": "review", "aadhaar": "block", "email": "review", "phone": "review"},
    "HIPAA": {"record": "block", "ssn": "block", "diagnosis": "review"},
    "PCI-DSS": {"card": "block", "iban": "block", "abroad by iban": "block"},
    "GDPR": {"email": "review", "phone": "review", "iban": "block", "abroad by iban": "block"},
    "CCPA": {"email": "review", "phone": "review", "ssn": "block"},
}


async def decide(rules: list[dict[str, Any]], **request: Any) -> str | None:
    blank = {"block_reason": None}
    found = MagicMock()
    found.scalars.return_value.all.return_value = [
        SimpleNamespace(id=uuid.uuid4(), sender_id=None, task_type=None, **blank | rule)
        for rule in sorted(rules, key=lambda rule: rule["priority"])
    ]
    db = AsyncMock()
    db.execute.return_value = found
    sender = SimpleNamespace(id=uuid.uuid4(), name="agent")
    result = await run_rules(request, sender, SimpleNamespace(id=uuid.uuid4()), db)
    return result["matched_rule_action"]


def test_every_pack_is_covered() -> None:
    assert set(STOPPED) == set(COMPLIANCE_PACKS)


@pytest.mark.asyncio
@pytest.mark.parametrize("framework", STOPPED)
async def test_what_a_pack_stops(framework: str) -> None:
    decisions = {
        name: await decide(COMPLIANCE_PACKS[framework], task_type="research", payload=payload)
        for name, payload in PAYLOADS.items()
    }
    assert {name: d for name, d in decisions.items() if d} == STOPPED[framework]


@pytest.mark.asyncio
async def test_a_condition_can_be_combined_with_others() -> None:
    rule = {
        "name": "No cards in tickets",
        "priority": 1,
        "action": "block",
        "condition_expr": {"_pii_check": "credit_card", "action": ["write", "send"]},
    }
    card = {"payload": PAYLOADS["card"]}
    assert await decide([rule], action="send", **card) == "block"
    assert await decide([rule], action="read", **card) is None
    assert await decide([rule], action="send", payload=PAYLOADS["nothing"]) is None


@pytest.mark.asyncio
async def test_an_unknown_check_never_applies() -> None:
    rule = {"name": "?", "priority": 1, "action": "block", "condition_expr": {"_pii_check": "x"}}
    assert await decide([rule], payload=PAYLOADS["card"]) is None
    rule["condition_expr"] = {"_compliance_check": "something new"}
    assert await decide([rule], payload=PAYLOADS["abroad"]) is None
