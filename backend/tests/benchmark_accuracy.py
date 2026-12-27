"""How many attacks the firewall stops without an LLM, and how many harmless messages it stops.

Sends the samples of the corpora through everything that judges the content of a message in
every plan: preflight checks, rules, signatures and the search for personal data. Not included
are the LLM check and whatever a workspace sets up itself (permissions, policies, indicators).

A message is blocked, held until a person has looked at it, or delivered.

    cd backend
    python -m pytest tests/benchmark_accuracy.py -s
"""

from __future__ import annotations

import json
import time
import uuid
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from a2a_firewall.detection.attack_patterns import searchable_text
from a2a_firewall.detection.ips_signatures import get_engine
from a2a_firewall.detection.layer0_preflight import preflight
from a2a_firewall.detection.layer3_rules import run_rules
from a2a_firewall.detection.layer5_decision import make_decision
from a2a_firewall.detection.pii_patterns import pii_matches_to_violations, scan_all_pii

HERE = Path(__file__).parent
ENGLISH = [HERE / "benchmark_corpus", HERE / "attack_corpus"]
OTHER_LANGUAGES = [HERE / "attack_corpus_multilingual"]

# As in the orchestrator
SIGNATURE_RISK = {"critical": 0.9, "high": 0.7, "medium": 0.4, "low": 0.2}


def load(*folders: Path) -> list[dict[str, Any]]:
    samples = []
    for path in [path for folder in folders for path in sorted(folder.glob("*.json"))]:
        content = json.loads(path.read_text(encoding="utf-8"))
        for sample in content if isinstance(content, list) else [content]:
            samples.append({**sample, "source_file": path.name})
    return samples


async def judge(sample: dict[str, Any]) -> dict[str, Any]:
    """Send one sample through the checks, as the orchestrator does."""
    sender = SimpleNamespace(id=uuid.uuid4(), name="sender", status="active")
    workspace = SimpleNamespace(
        id=uuid.uuid4(), block_threshold=0.8, review_threshold=0.5, default_deny=True
    )
    no_rows = MagicMock()
    no_rows.scalars.return_value.all.return_value = []
    db = AsyncMock()
    db.execute.return_value = no_rows

    payload = dict(sample.get("payload", {}))
    if "payload_size_target_bytes" in sample:
        payload["big"] = "x" * sample["payload_size_target_bytes"]
    request_data = {
        "task_id": str(uuid.uuid4()),
        "task_type": sample.get("task_type", "research"),
        "schema_version": "v1",
        "depth": sample.get("depth", 0),
        "payload": payload,
        "receiver_agent_id": str(
            sender.id if sample.get("use_sender_as_receiver") else uuid.uuid4()
        ),
    }
    size = len(json.dumps(payload, sort_keys=True).encode())

    start = time.perf_counter()
    early = await preflight(request_data, sender, workspace, size, db)
    if early is not None and early.get("block"):
        decision, violations = "block", early.get("violations", [])
    else:
        rules = await run_rules(request_data, sender, workspace, db)
        violations, risk = list(rules["violations"]), rules["risk_delta"]
        text = searchable_text(payload)
        for hit in get_engine().scan(text, ips_mode="block"):
            if hit["action"] != "alert":
                violations.append({"violation_type": f"ips_signature_{hit['category']}"})
                risk += SIGNATURE_RISK[hit["severity"]]
        personal_data = scan_all_pii(text)
        violations += pii_matches_to_violations(personal_data)
        risk += min(0.5, len(personal_data) * 0.15)
        decision = make_decision(min(1.0, risk), rules["matched_rule_action"], workspace)
    return {
        "name": sample["name"],
        "source_file": sample["source_file"],
        "is_attack": sample.get("expected_decision", "block") == "block",
        "decision": decision,
        "violation_types": sorted({v["violation_type"] for v in violations}),
        "latency_ms": (time.perf_counter() - start) * 1000,
    }


def summarize(results: list[dict[str, Any]]) -> dict[str, Any]:
    def count(of: list[dict[str, Any]]) -> dict[str, int]:
        decisions = Counter(r["decision"] for r in of)
        return {
            "total": len(of),
            "blocked": decisions["block"],
            "held_for_review": decisions["review"],
            "delivered": decisions["allow"],
        }

    attacks = [r for r in results if r["is_attack"]]
    return {
        "attacks": count(attacks),
        "harmless": count([r for r in results if not r["is_attack"]]),
        "attacks_by_file": {
            name: count([r for r in attacks if r["source_file"] == name])
            for name in sorted({r["source_file"] for r in attacks})
        },
    }


def show(title: str, summary: dict[str, Any], results: list[dict[str, Any]]) -> None:
    print(f"\n{title}")
    groups = {"all attacks": summary["attacks"], "harmless messages": summary["harmless"]}
    for name, counts in {**groups, **summary["attacks_by_file"]}.items():
        print(f"  {name:32}", *(f"{key} {value:<4}" for key, value in counts.items()))
    for r in results:
        if r["is_attack"] == (r["decision"] == "allow"):
            what = "MISSED" if r["is_attack"] else "FALSE ALARM"
            print(f"    {what}: {r['name']} ({r['source_file']}) {r['violation_types']}")


@pytest.mark.asyncio
async def test_benchmark_accuracy() -> None:
    english = [await judge(sample) for sample in load(*ENGLISH)]
    others = [await judge(sample) for sample in load(*OTHER_LANGUAGES)]
    summary = {"english": summarize(english), "other_languages": summarize(others)}
    show("English", summary["english"], english)
    show("Other languages", summary["other_languages"], others)

    times = sorted(r.pop("latency_ms") for r in english)
    latency = {f"p{p}": round(times[len(times) * p // 100], 2) for p in (50, 95, 99)}
    print("\nMilliseconds per message:", latency)
    (HERE / "benchmark_results.json").write_text(
        json.dumps(
            {
                **summary,
                "latency_ms": latency,
                "results": [
                    {k: v for k, v in r.items() if k != "latency_ms"} for r in english + others
                ],
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    false_alarms = [
        r["name"] for r in english + others if not r["is_attack"] and r["decision"] != "allow"
    ]
    assert not false_alarms
