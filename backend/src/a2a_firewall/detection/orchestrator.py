from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import secrets
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, cast

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from a2a_firewall.core.actor import FIREWALL
from a2a_firewall.core.audit_logger import add_audit_entry
from a2a_firewall.core.config import settings
from a2a_firewall.core.quota_manager import (
    TIER_LIMITS,
    check_tier_quota,
    get_workspace_tier,
    record_inspection_usage,
)
from a2a_firewall.core.rate_limit import check_agent, check_agent_async, get_backend
from a2a_firewall.core.workflow_engine import WORKFLOW_QUARANTINED, compute_workflow_state
from a2a_firewall.core.workflow_quarantine import as_uuid, find_quarantine, load_workflow
from a2a_firewall.db.models import (
    AgentIdentity,
    DelegationChain,
    EvidenceEnvelopeRow,
    ReviewItem,
    SOCAlert,
    Task,
    TelemetryRow,
    TraceEvent,
    Violation,
    WorkflowInstance,
)
from a2a_firewall.detection.attack_patterns import searchable_text
from a2a_firewall.detection.indicators import find_indicators
from a2a_firewall.detection.ips_signatures import get_engine
from a2a_firewall.detection.layer0_preflight import preflight
from a2a_firewall.detection.layer1_schema import validate_schema
from a2a_firewall.detection.layer2_permissions import check_permissions
from a2a_firewall.detection.layer3_rules import run_rules
from a2a_firewall.detection.layer4_groq import (
    contains_non_ascii_script,
    get_llm_client_for_workspace,
    groq_inspect,
)
from a2a_firewall.detection.layer5_decision import make_decision

logger = logging.getLogger(__name__)

ALL_AGENTS_STOPPED = "all_agents_stopped"

# Blocks that no policy rule or LLM verdict may override.
_HARD_BLOCK_VIOLATIONS = frozenset(
    {
        "invalid_signature",
        "message_hash_mismatch",
        "invalid_timestamp",
        "invalid_delegation_token",
        "delegation_token_parse_error",
        WORKFLOW_QUARANTINED,
        ALL_AGENTS_STOPPED,
    }
)

# "Not fully inspected" markers. They hold a message for review but are not
# evidence of an attack, so they are kept out of the threat-intel feed.
_COVERAGE_GAPS = frozenset({"semantic_layer_unavailable", "partial_inspection"})
_NOT_THREATS = _COVERAGE_GAPS | {WORKFLOW_QUARANTINED, ALL_AGENTS_STOPPED}


async def _stopped_by_people(
    request_data: dict[str, Any], workspace: Any, db: AsyncSession
) -> list[dict[str, Any]]:
    """Whether someone stopped all agents, or quarantined the workflow of this message."""
    stops: list[dict[str, Any]] = []
    if isinstance(getattr(workspace, "agents_stopped_at", None), datetime):
        stops.append(
            {
                "layer": "policy",
                "violation_type": ALL_AGENTS_STOPPED,
                "severity": "high",
                "details": {
                    "hint": "Someone stopped all agents of this workspace. Their messages are "
                    "refused until someone resumes them on the Agents page.",
                },
            }
        )
    quarantined = await find_quarantine(
        db,
        workspace.id,
        root_task_id=as_uuid(request_data.get("root_task_id") or request_data.get("task_id")),
        task_ids=(
            as_uuid(request_data.get("task_id")),
            as_uuid(request_data.get("parent_task_id")),
        ),
    )
    if quarantined:
        stops.append(
            {
                "layer": "policy",
                "violation_type": WORKFLOW_QUARANTINED,
                "severity": "high",
                "details": {
                    "root_task_id": str(quarantined),
                    "hint": "This workflow is quarantined. Its messages are refused until "
                    "someone releases it on the Workflows page.",
                },
            }
        )
    return stops


async def _check_stops(
    request_data: dict[str, Any], sender: Any, workspace: Any, db: AsyncSession
) -> list[dict[str, Any]]:
    """Look up what people stopped, and note whether the firewall only logs this message.

    In log-only mode the firewall stops nothing itself. What people stopped stays stopped.
    """
    stops = await _stopped_by_people(request_data, workspace, db)
    request_data["_log_only"] = (
        getattr(workspace, "enforcement", None) == "log_only"
        and not stops
        and sender.status != "suspended"
    )
    return stops


def _outcome(req: dict[str, Any], decision: str) -> dict[str, Any]:
    """What to store about a decision. In log-only mode the message passes all the same."""
    if not req.get("_log_only"):
        return {"decision": decision}
    return {"decision": "allow", "would_decide": decision}


def _answer(req: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
    """What the sender is told. In log-only mode: go ahead, and what would have happened."""
    if not req.get("_log_only"):
        return result
    return {
        **result,
        "decision": "allow",
        "allowed_to_proceed": True,
        "review_token": None,
        "block_reason": None,
        "log_only": {"decision": result["decision"], "reason": result.get("block_reason")},
    }


def _coverage_gap(
    groq_result: dict[str, Any], matched_rule_action: str | None, workspace: Any
) -> str | None:
    """Why an otherwise allowed message must wait for a human, if it must.

    Workspaces opt out with ``fail_mode="open"``; an explicit allow rule wins,
    as it does over every other semantic verdict.
    """
    if matched_rule_action == "allow" or getattr(workspace, "fail_mode", "closed") == "open":
        return None
    if groq_result.get("unavailable"):
        return "semantic_layer_unavailable"
    if groq_result.get("partial_coverage"):
        return "partial_inspection"
    return None


def _replay_matches(
    cached: Any, request_data: dict[str, Any], sender: Any, workspace: Any, payload_hash: str
) -> bool:
    """True only if a reused task_id carries the exact request that was decided.

    Otherwise an agent could get a harmless payload allowed and then reuse its
    task_id to have a different payload waved through (or read another
    tenant's decision).
    """
    return (
        str(cached.workspace_id) == str(workspace.id)
        and str(cached.sender_id) == str(sender.id)
        and str(cached.receiver_id) == str(uuid.UUID(request_data["receiver_agent_id"]))
        and cached.payload_hash == payload_hash
        and cached.task_type == request_data.get("task_type")
        and cached.resource_type == request_data.get("resource_type")
        and cached.resource_id == request_data.get("resource_id")
        and cached.action == request_data.get("action")
    )


def _blocked_without_task(
    request_data: dict[str, Any], reason: str, violations: list[dict[str, Any]], trace_id: str
) -> dict[str, Any]:
    """A block response, in the standard shape, for requests that get no Task row."""
    return {
        "task_id": request_data["task_id"],
        "decision": "block",
        "allowed_to_proceed": False,
        "risk_score": 1.0,
        "violations": violations,
        "review_token": None,
        "block_reason": reason,
        "latency_ms": 0,
        "trace_id": trace_id,
        "evidence_id": None,
    }


async def refuse_unknown_receiver(
    request_data: dict[str, Any], problem: str, sender: Any, workspace: Any, db: AsyncSession
) -> dict[str, Any]:
    """Block a message for someone who is not an agent of the workspace.

    A block, not an error: some callers let a message pass when the firewall fails. A
    Task needs a receiver, so only telemetry records it.
    """
    start = time.monotonic()
    await _check_stops(request_data, sender, workspace, db)
    violations = [
        {
            "layer": "rule",
            "violation_type": "unknown_receiver",
            "severity": "high",
            "details": {"receiver": request_data["receiver_agent_id"][:100], "hint": problem},
        }
    ]
    trace_id = cast(str, request_data.get("trace_id") or uuid.uuid4().hex)
    result = _blocked_without_task(request_data, "permission_denied", violations, trace_id)
    request_data = {**request_data, "receiver_agent_id": None}
    await _emit_telemetry(
        result, request_data, sender, workspace, db, start, [], violations=violations
    )
    return _answer(request_data, result)


async def run_inspection(
    request_data: dict[str, Any], sender: Any, workspace: Any, db: AsyncSession
) -> dict[str, Any]:
    """Decide about a message. In log-only mode that is recorded, and the message passes."""
    stops = await _check_stops(request_data, sender, workspace, db)
    return _answer(request_data, await _inspect(request_data, sender, workspace, db, stops))


async def _inspect(
    request_data: dict[str, Any],
    sender: Any,
    workspace: Any,
    db: AsyncSession,
    stops: list[dict[str, Any]],
) -> dict[str, Any]:
    """Run the full 5-layer detection pipeline plus identity/delegation checks and telemetry emission.

    Identity and delegation verification are now integrated:
    - Layer -0.5: Verify sender's Ed25519 signature (if present)
    - Layer -0.5: Verify delegation token chain (if present)
    - Emit structured telemetry event for correlation engine
    """
    start = time.monotonic()

    # ---------- Per-agent rate limit (layer -1) ----------
    if get_backend() == "postgres":
        agent_allowed, agent_count = await check_agent_async(f"agent:{sender.id}", db)
    else:
        agent_allowed, agent_count = check_agent(str(sender.id))
    rate_event = {
        "name": "firewall.rate_limit",
        "span_id": uuid.uuid4().hex,
        "parent_span_id": cast(str, request_data.get("parent_span_id") or uuid.uuid4().hex),
        "duration_ms": None,
        "attributes": {
            "scope": "agent",
            "allowed": agent_allowed,
            "current_count": agent_count,
        },
    }
    trace_events: list[dict[str, Any]] = [rate_event]

    if not agent_allowed:
        result = await _rate_limit_response(
            request_data,
            sender,
            workspace,
            db,
            trace_events=trace_events,
            scope="agent",
            current_count=agent_count,
        )
        await _emit_telemetry(
            result,
            request_data,
            sender,
            workspace,
            db,
            start,
            trace_events,
            violations=result.get("violations", []),
        )
        return result

    violations: list[dict[str, Any]] = [*stops]
    risk_score = 0.0
    matched_rule_id: str | None = None
    groq_result: dict[str, Any] | None = None

    payload_str = json.dumps(request_data["payload"], sort_keys=True)
    payload_hash = hashlib.sha256(payload_str.encode()).hexdigest()
    payload_size = len(payload_str.encode())

    trace_id = cast(str, request_data.get("trace_id") or uuid.uuid4().hex)
    parent_span_id = cast(str, request_data.get("parent_span_id") or uuid.uuid4().hex)
    rate_event["parent_span_id"] = parent_span_id

    # ---------- Tier Quota check (layer -2) ----------
    quota_allowed, quota_info = await check_tier_quota(workspace.id, db)
    if not quota_allowed:
        upgrade_url = f"{settings.FRONTEND_URL.rstrip('/')}/pricing"
        return {
            "decision": "rate_limited",
            "allowed_to_proceed": False,
            "block_reason": "tier_limit_reached",
            "reason": (
                f"Monthly inspection limit reached ({quota_info['used']}/{quota_info['limit']}). "
                f"Upgrade at {upgrade_url}"
            ),
            "upgrade_url": upgrade_url,
            "risk_score": 1.0,
            "violations": [
                {"layer": "quota", "violation_type": "tier_limit_reached", "severity": "critical"}
            ],
            "task_id": request_data.get("task_id"),
        }

    # ---------- Spend limit check ----------
    from a2a_firewall.core.spend_manager import (
        check_spend_limits,
        estimate_tokens,
        record_spend_transaction,
    )

    estimated_tokens = estimate_tokens(request_data.get("payload", {}))
    spend_check = await check_spend_limits(workspace.id, sender.id, estimated_tokens, db)
    if not spend_check.get("allowed", True):
        spend_reason = spend_check.get("reason", "spend_limit_exceeded")
        violations.append(
            {
                "layer": "spend",
                "violation_type": spend_reason,
                "severity": "critical",
                "details": spend_check.get("details", {}),
            }
        )
        task_uuid = uuid.UUID(request_data["task_id"])
        blocked_task = Task(
            id=task_uuid,
            workspace_id=workspace.id,
            root_task_id=uuid.UUID(request_data.get("root_task_id") or request_data["task_id"]),
            parent_task_id=uuid.UUID(request_data["parent_task_id"])
            if request_data.get("parent_task_id")
            else None,
            depth=request_data.get("depth", 0),
            sender_id=sender.id,
            receiver_id=uuid.UUID(request_data["receiver_agent_id"]),
            task_type=request_data["task_type"],
            schema_version=request_data.get("schema_version", "v1"),
            resource_type=request_data.get("resource_type"),
            resource_id=request_data.get("resource_id"),
            action=request_data.get("action"),
            payload=request_data["payload"],
            payload_hash=payload_hash,
            payload_size_bytes=payload_size,
            risk_score=1.0,
            **_outcome(request_data, "block"),
            decision_reason=f"Blocked: {spend_reason}",
            matched_rule_id=None,
            groq_called=False,
            total_latency_ms=int((time.monotonic() - start) * 1000),
            trace_id=trace_id,
            span_id=uuid.uuid4().hex,
            created_at=datetime.now(UTC),
        )
        db.add(blocked_task)
        await db.commit()
        return {
            "decision": "block",
            "allowed_to_proceed": False,
            "block_reason": spend_reason,
            "reason": f"Blocked: {spend_reason}",
            "risk_score": 1.0,
            "violations": violations,
            "task_id": request_data["task_id"],
        }

    # ---------- Identity & Delegation checks ----------
    layer_start = time.monotonic()
    signature_valid = True
    delegation_chain: list[str] = []
    delegation_depth = 0

    # Verify the sender's Ed25519 signature against its REGISTERED public key.
    # A client-supplied public key is self-asserted and cannot be trusted for
    # identity — an attacker would simply supply a key they control.
    sender_signature = request_data.get("sender_signature")
    if sender_signature:
        from a2a_firewall.core.identity import parse_public_key
        from a2a_firewall.core.signing import compute_message_hash

        identity_row = await db.execute(
            select(AgentIdentity).where(AgentIdentity.agent_id == sender.id)
        )
        registered = identity_row.scalar_one_or_none()

        if registered is None:
            signature_valid = False
            violations.append(
                {
                    "layer": "identity",
                    "violation_type": "identity_not_registered",
                    "severity": "high",
                    "details": {
                        "sender_id": str(sender.id),
                        "hint": "Message was signed but the sender has no registered Ed25519 "
                        "identity. Register via POST /v1/identity/register-identity.",
                    },
                }
            )
            risk_score = max(risk_score, 0.7)
        else:
            sender_message_hash = request_data.get("message_hash")
            sender_timestamp = request_data.get("timestamp")

            if not sender_message_hash or sender_timestamp is None:
                signature_valid = False
                violations.append(
                    {
                        "layer": "identity",
                        "violation_type": "signature_unverifiable",
                        "severity": "high",
                        "details": {
                            "sender_id": str(sender.id),
                            "hint": "message_hash and timestamp are required to verify a signed payload.",
                        },
                    }
                )
                risk_score = max(risk_score, 0.7)
            else:
                try:
                    ts = float(sender_timestamp)
                except (TypeError, ValueError):
                    signature_valid = False
                    violations.append(
                        {
                            "layer": "identity",
                            "violation_type": "invalid_timestamp",
                            "severity": "high",
                            "details": {"sender_id": str(sender.id)},
                        }
                    )
                    risk_score = max(risk_score, 0.7)
                    ts = 0.0

                # 1. The signed hash must match a recomputation over the payload.
                expected_hash = compute_message_hash(
                    request_data.get("payload", {}),
                    str(sender.id),
                    str(
                        request_data.get("_signed_receiver")
                        or request_data.get("receiver_agent_id", "")
                    ),
                    ts,
                )
                if expected_hash != sender_message_hash:
                    signature_valid = False
                    violations.append(
                        {
                            "layer": "identity",
                            "violation_type": "message_hash_mismatch",
                            "severity": "high",
                            "details": {"sender_id": str(sender.id)},
                        }
                    )
                    risk_score = max(risk_score, 0.7)
                else:
                    # 2. Verify the signature with the registered key.
                    try:
                        pub_key = parse_public_key(str(registered.public_key))
                        pub_key.verify(
                            bytes.fromhex(sender_signature),
                            bytes.fromhex(sender_message_hash),
                        )
                        signature_valid = True
                    except Exception:
                        signature_valid = False
                        violations.append(
                            {
                                "layer": "identity",
                                "violation_type": "invalid_signature",
                                "severity": "critical",
                                "details": {"sender_id": str(sender.id)},
                            }
                        )
                        risk_score = max(risk_score, 1.0)

    # Check delegation token if present
    delegation_token_compact = request_data.get("delegation_token")
    parent_caveats: list[str] | None = None
    if delegation_token_compact:
        try:
            from a2a_firewall.core.delegation import (
                token_from_compact,
                verify_token,
            )
            from a2a_firewall.core.security import derive_workspace_signing_seed

            root_key = derive_workspace_signing_seed(str(workspace.id))
            token = token_from_compact(delegation_token_compact)
            verification = verify_token(token, root_key)
            if not verification.valid:
                violations.append(
                    {
                        "layer": "delegation",
                        "violation_type": "invalid_delegation_token",
                        "severity": "critical",
                        "details": {"reason": verification.reason},
                    }
                )
                risk_score = 1.0
            else:
                parent_caveats = list(verification.caveats)
                delegation_chain = (
                    verification.parsed.get("delegation_chain", "").split(",")
                    if verification.parsed.get("delegation_chain")
                    else []
                )
                delegation_depth = (
                    len(delegation_chain) if delegation_chain else request_data.get("depth", 0)
                )
        except Exception as e:
            violations.append(
                {
                    "layer": "delegation",
                    "violation_type": "delegation_token_parse_error",
                    "severity": "high",
                    "details": {"error": str(e)[:200]},
                }
            )
            risk_score = max(risk_score, 0.8)

    # Stash delegation metadata on request_data for _save_and_return to write DelegationChain
    if delegation_token_compact:
        request_data["_delegation_token_compact"] = delegation_token_compact
        request_data["_parent_caveats"] = parent_caveats or []
        request_data["_delegation_depth"] = delegation_depth
        request_data["_delegation_signature_valid"] = signature_valid

    trace_events.append(
        {
            "name": "firewall.identity",
            "span_id": uuid.uuid4().hex,
            "parent_span_id": parent_span_id,
            "duration_ms": int((time.monotonic() - layer_start) * 1000),
            "attributes": {
                "signed": bool(sender_signature),
                "delegated": bool(delegation_token_compact),
                "violations_count": len(violations),
            },
        }
    )

    hard_block_reason = next(
        (v["violation_type"] for v in violations if v["violation_type"] in _HARD_BLOCK_VIOLATIONS),
        None,
    )

    # ---------- Layer 0: preflight ----------
    layer_start = time.monotonic()
    pre = await preflight(request_data, sender, workspace, payload_size, db)
    preflight_ms = int((time.monotonic() - layer_start) * 1000)

    trace_events.append(
        {
            "name": "firewall.preflight",
            "span_id": uuid.uuid4().hex,
            "parent_span_id": parent_span_id,
            "duration_ms": preflight_ms,
            "attributes": {
                "blocked": bool(pre and pre.get("block")),
                "idempotent_replay": bool(pre and pre.get("idempotent_replay")),
                "violations_count": len(pre.get("violations", [])) if pre else 0,
                "reason": pre.get("reason") if pre else None,
            },
        }
    )

    if pre and pre.get("idempotent_replay"):
        # The task_id is already taken, so these blocks cannot be saved as a Task;
        # telemetry still records them.
        if not _replay_matches(pre["cached_task"], request_data, sender, workspace, payload_hash):
            hard_block_reason = "task_id_conflict"
            violations.append(
                {
                    "layer": "rule",
                    "violation_type": "task_id_conflict",
                    "severity": "critical",
                    "details": {"hint": "task_id was already used for a different request"},
                }
            )
        if hard_block_reason:
            result = _blocked_without_task(request_data, hard_block_reason, violations, trace_id)
            await _emit_telemetry(
                result,
                request_data,
                sender,
                workspace,
                db,
                start,
                trace_events,
                violations=violations,
                signature_valid=signature_valid,
                delegation_chain=delegation_chain,
                delegation_depth=delegation_depth,
            )
            return result
        result = await _replay_response(
            pre["cached_task"], db, trace_id, parent_span_id, trace_events
        )
        await _emit_telemetry(
            result,
            request_data,
            sender,
            workspace,
            db,
            start,
            trace_events,
            violations=[],
            signature_valid=signature_valid,
            delegation_chain=delegation_chain,
            delegation_depth=delegation_depth,
        )
        return result

    if hard_block_reason or (pre and pre.get("block")):
        blocked = pre or {}
        violations.extend(blocked.get("violations", []))
        risk_score = max(risk_score, blocked.get("risk_score", 0), 1.0 if hard_block_reason else 0)
        result = await _save_and_return(
            "block",
            hard_block_reason or blocked["reason"],
            request_data,
            sender,
            workspace,
            payload_hash,
            payload_size,
            risk_score,
            violations,
            None,
            False,
            None,
            start,
            db,
            trace_id,
            parent_span_id,
            trace_events,
        )
        await _emit_telemetry(
            result,
            request_data,
            sender,
            workspace,
            db,
            start,
            trace_events,
            violations=violations,
            signature_valid=signature_valid,
            delegation_chain=delegation_chain,
            delegation_depth=delegation_depth,
        )
        return result

    # ---------- Layer 1: schema ----------
    layer_start = time.monotonic()
    schema_result = await validate_schema(request_data, workspace, db)
    schema_ms = int((time.monotonic() - layer_start) * 1000)
    trace_events.append(
        {
            "name": "firewall.schema",
            "span_id": uuid.uuid4().hex,
            "parent_span_id": parent_span_id,
            "duration_ms": schema_ms,
            "attributes": {
                "violations_count": len(schema_result["violations"]),
                "valid": len(schema_result["violations"]) == 0,
            },
        }
    )

    if schema_result["violations"]:
        violations.extend(schema_result["violations"])
        result = await _save_and_return(
            "block",
            "schema_validation_failed",
            request_data,
            sender,
            workspace,
            payload_hash,
            payload_size,
            1.0,
            violations,
            None,
            False,
            None,
            start,
            db,
            trace_id,
            parent_span_id,
            trace_events,
        )
        await _emit_telemetry(
            result,
            request_data,
            sender,
            workspace,
            db,
            start,
            trace_events,
            violations=violations,
            signature_valid=signature_valid,
            delegation_chain=delegation_chain,
            delegation_depth=delegation_depth,
        )
        return result

    # ---------- Layer 2: permissions ----------
    layer_start = time.monotonic()
    perm_result = await check_permissions(
        request_data, sender, workspace, db, parent_caveats=parent_caveats
    )
    perms_ms = int((time.monotonic() - layer_start) * 1000)
    trace_events.append(
        {
            "name": "firewall.permissions",
            "span_id": uuid.uuid4().hex,
            "parent_span_id": parent_span_id,
            "duration_ms": perms_ms,
            "attributes": {
                "allowed": bool(perm_result["allowed"]),
                "default_deny": bool(workspace.default_deny),
                "check": perm_result.get("check"),
                "non_amplification_enforced": parent_caveats is not None,
            },
        }
    )

    if not perm_result["allowed"]:
        # Differentiate non-amplification from generic permission denial
        if perm_result.get("check") == "non_amplification_violation":
            violations.append(
                {
                    "layer": "delegation",
                    "violation_type": "non_amplification_violation",
                    "severity": "critical",
                    "details": {
                        "requested": perm_result.get("requested", []),
                        "parent_caveats": perm_result.get("parent_caveats", []),
                    },
                }
            )
        else:
            violations.append(
                {
                    "layer": "rule",
                    "violation_type": "sender_not_permitted",
                    "severity": "high",
                    "details": {},
                }
            )
        result = await _save_and_return(
            "block",
            "permission_denied",
            request_data,
            sender,
            workspace,
            payload_hash,
            payload_size,
            1.0,
            violations,
            None,
            False,
            None,
            start,
            db,
            trace_id,
            parent_span_id,
            trace_events,
        )
        await _emit_telemetry(
            result,
            request_data,
            sender,
            workspace,
            db,
            start,
            trace_events,
            violations=violations,
            signature_valid=signature_valid,
            delegation_chain=delegation_chain,
            delegation_depth=delegation_depth,
        )
        return result

    # ---------- Layer 3: rules ----------
    layer_start = time.monotonic()
    rule_result = await run_rules(request_data, sender, workspace, db)
    rules_ms = int((time.monotonic() - layer_start) * 1000)
    trace_events.append(
        {
            "name": "firewall.rules",
            "span_id": uuid.uuid4().hex,
            "parent_span_id": parent_span_id,
            "duration_ms": rules_ms,
            "attributes": {
                "violations_count": len(rule_result["violations"]),
                "risk_delta": rule_result["risk_delta"],
                "matched_rule_id": rule_result.get("matched_rule_id"),
                "matched_rule_action": rule_result.get("matched_rule_action"),
            },
        }
    )
    violations.extend(rule_result["violations"])
    risk_score = min(1.0, risk_score + rule_result["risk_delta"])
    matched_rule_id = rule_result.get("matched_rule_id")

    # ---------- Built-in signatures and the workspace's own threat indicators ----------
    ips_mode = getattr(workspace, "ips_mode", None) or settings.IPS_DEFAULT_MODE
    readable_payload = searchable_text(request_data["payload"])
    ips_matches = get_engine().scan(readable_payload, ips_mode=ips_mode)
    try:
        ips_matches += await find_indicators(db, workspace.id, request_data["payload"], ips_mode)
    except Exception:
        logger.exception("Checking for the threat indicators of a workspace failed")
    for sig_match in ips_matches:
        if sig_match["action"] != "alert":
            violations.append(
                {
                    "layer": "rule",
                    "violation_type": f"ips_signature_{sig_match['category']}",
                    "severity": sig_match["severity"],
                    "details": {
                        "signature_id": sig_match["signature_id"],
                        "category": sig_match["category"],
                        "description": sig_match["description"],
                        "mitre_technique": sig_match.get("mitre_technique"),
                        "ips_action": sig_match["action"],
                    },
                }
            )
            sig_risk = {"critical": 0.9, "high": 0.7, "medium": 0.4, "low": 0.2}.get(
                sig_match["severity"], 0.3
            )
            risk_score = min(1.0, risk_score + sig_risk)

    if ips_matches:
        trace_events.append(
            {
                "name": "firewall.ips_signatures",
                "span_id": uuid.uuid4().hex,
                "parent_span_id": parent_span_id,
                "duration_ms": None,
                "attributes": {
                    "matches_count": len(ips_matches),
                    "ips_mode": ips_mode,
                    "signature_ids": [m["signature_id"] for m in ips_matches],
                },
            }
        )

    # ---------- PII / Compliance pattern scan (new) ----------
    try:
        from a2a_firewall.detection.pii_patterns import pii_matches_to_violations, scan_all_pii

        pii_matches = scan_all_pii(readable_payload)
        if pii_matches:
            pii_violations = pii_matches_to_violations(pii_matches)
            violations.extend(pii_violations)
            pii_risk = min(0.5, len(pii_matches) * 0.15)
            risk_score = min(1.0, risk_score + pii_risk)

            trace_events.append(
                {
                    "name": "firewall.pii_scan",
                    "span_id": uuid.uuid4().hex,
                    "parent_span_id": parent_span_id,
                    "duration_ms": None,
                    "attributes": {
                        "pii_matches_count": len(pii_matches),
                        "pattern_types": list({m.pattern_type for m in pii_matches}),
                    },
                }
            )
    except Exception:
        pass  # PII scan failure must not block the pipeline

    # ---------- Layer 3b: CVE Risk (new) ----------
    try:
        from a2a_firewall.detection.layer3b_cve_risk import run_cve_risk

        layer_start = time.monotonic()
        cve_result = await run_cve_risk(request_data, sender, workspace, db)
        cve_ms = int((time.monotonic() - layer_start) * 1000)
        if cve_result["violations"]:
            violations.extend(cve_result["violations"])
            risk_score = min(1.0, risk_score + cve_result["risk_delta"])
            trace_events.append(
                {
                    "name": "firewall.cve_risk",
                    "span_id": uuid.uuid4().hex,
                    "parent_span_id": parent_span_id,
                    "duration_ms": cve_ms,
                    "attributes": {
                        "cve_matches_count": len(cve_result.get("cve_matches", [])),
                        "risk_delta": cve_result["risk_delta"],
                    },
                }
            )
    except Exception:
        pass  # CVE lookup failure must not block the pipeline

    # ---------- Intent resolution for delegation-bound requests ----------
    # Resolve declared_intent: either from the request itself (root task creation)
    # or by looking up the root task's declared_intent for child delegated tasks.
    declared_intent: str | None = request_data.get("declared_intent")
    intent_drift_score: float | None = None
    task_id_str = request_data.get("task_id", "")
    root_task_id_str = request_data.get("root_task_id") or task_id_str

    if (
        not declared_intent
        and parent_caveats is not None
        and root_task_id_str
        and root_task_id_str != task_id_str
    ):
        # Child delegated task: look up the root task's declared intent
        try:
            root_row = await db.execute(
                select(Task).where(
                    Task.id == uuid.UUID(root_task_id_str), Task.workspace_id == workspace.id
                )
            )
            root_task = root_row.scalar_one_or_none()
            if root_task and root_task.declared_intent:
                declared_intent = str(root_task.declared_intent)
        except Exception:  # noqa: BLE001
            pass  # root task not found — intent-binding simply won't activate

    # ---------- Layer 4: LLM semantic intent verification & injection guard (BYOK) ----------
    # Look up workspace BYOK LLM client
    llm_client, skip_reason, _ = await get_llm_client_for_workspace(
        getattr(workspace, "id", None), db
    )
    # A workspace without an LLM of its own uses the one of this installation, if there is one
    if skip_reason == "no_llm_key_configured" and settings.GROQ_API_KEY:
        skip_reason = None

    tier = await get_workspace_tier(workspace.id, db)
    llm_enabled = TIER_LIMITS.get(tier, TIER_LIMITS["free"])["llm_layer_enabled"]
    if not llm_enabled:
        skip_reason = "tier_limit"

    groq_called = skip_reason is None
    injection_only = (
        risk_score == 0
        and not (declared_intent and parent_caveats is not None)
        # Targeted exception: the English-only keyword rules cannot cover
        # non-Latin/accented-Latin payloads, so never trust the cheap
        # injection-only prompt for them — use the full semantic prompt.
        and not contains_non_ascii_script(request_data.get("payload", {}))
    )
    layer_start = time.monotonic()
    groq_result = await groq_inspect(
        request_data,
        sender,
        workspace,
        payload_hash,
        declared_intent=declared_intent if parent_caveats is not None else None,
        injection_only=injection_only,
        rules_risk_delta=rule_result.get("risk_delta", 0.0),
        llm_client=llm_client,
        skip_reason=skip_reason,
    )
    groq_model = groq_result.get("model")
    groq_ms = int((time.monotonic() - layer_start) * 1000)
    trace_events.append(
        {
            "name": "firewall.groq",
            "span_id": uuid.uuid4().hex,
            "parent_span_id": parent_span_id,
            "duration_ms": groq_ms,
            "attributes": {
                "called": bool(groq_result.get("called", groq_called)),
                "skipped_reason": groq_result.get("skipped_reason"),
                "injection_detected": bool(groq_result.get("injection_detected")),
                "hallucination_count": len(groq_result.get("hallucination_flags") or []),
                "hallucination_flags": groq_result.get("hallucination_flags") or [],
                "model": groq_model,
                "rationale_excerpt": (groq_result.get("rationale") or "")[:120],
                "risk_delta": groq_result.get("risk_score_delta", 0),
                "injection_only": injection_only,
            },
        }
    )
    if groq_result.get("injection_detected"):
        violations.append(
            {
                "layer": "semantic",
                "violation_type": "prompt_injection",
                "severity": "critical"
                if groq_result.get("risk_score_delta", 0.8) >= 0.8
                else "high",
                "details": groq_result,
            }
        )
        groq_delta = groq_result.get("risk_score_delta", 0.8)
        risk_score = min(1.0, max(risk_score, groq_delta))
    else:
        # Apply delta (which may be negative to downgrade regex false-positives, or positive for grey-zone)
        risk_score = max(0.0, min(1.0, risk_score + groq_result.get("risk_score_delta", 0)))

    # Intent-binding: check if the payload drifts from the declared intent
    if declared_intent and parent_caveats is not None:
        intent_drift_score = groq_result.get("intent_consistency")
        if (
            isinstance(intent_drift_score, (int, float))
            and intent_drift_score > settings.INTENT_DRIFT_THRESHOLD
        ):
            violations.append(
                {
                    "layer": "semantic",
                    "violation_type": "intent_drift",
                    "severity": "critical",
                    "details": {
                        "declared_intent": declared_intent,
                        "intent_drift_score": intent_drift_score,
                        "threshold": settings.INTENT_DRIFT_THRESHOLD,
                        "rationale": groq_result.get("rationale", ""),
                    },
                }
            )
            risk_score = 1.0

    # ---------- Layer 5: decision ----------
    decision = make_decision(risk_score, rule_result.get("matched_rule_action"), workspace)
    gap = _coverage_gap(groq_result, rule_result.get("matched_rule_action"), workspace)
    if decision == "allow" and gap:
        decision = "review"
        violations.append(
            {
                "layer": "semantic",
                "violation_type": gap,
                "severity": "medium",
                "details": {
                    "rationale": groq_result.get("rationale", ""),
                    "max_inspected_chars": settings.LLM_MAX_PAYLOAD_CHARS,
                },
            }
        )
    trace_events.append(
        {
            "name": "firewall.decision",
            "span_id": uuid.uuid4().hex,
            "parent_span_id": parent_span_id,
            "duration_ms": 0,
            "attributes": {
                "decision": decision,
                "risk_score": risk_score,
                "final_reason": rule_result.get("matched_rule_action"),
            },
        }
    )
    # Stash intent fields on request_data for _save_and_return to persist
    request_data["_declared_intent"] = declared_intent
    request_data["_intent_drift_score"] = intent_drift_score

    result = await _save_and_return(
        decision,
        _reason(decision, rule_result, violations),
        request_data,
        sender,
        workspace,
        payload_hash,
        payload_size,
        risk_score,
        violations,
        groq_result,
        groq_called,
        matched_rule_id,
        start,
        db,
        trace_id,
        parent_span_id,
        trace_events,
        groq_model,
    )

    # ---------- Post-decision: SOC Alert creation (new) ----------
    if violations and decision in ("block", "review"):
        try:
            from a2a_firewall.api.routes.soc import create_soc_alert

            # Get chain_hash if delegation was involved
            _chain_hash = None
            if request_data.get("_delegation_token_compact"):
                _chain_hash = hashlib.sha256(
                    f"{request_data.get('task_id')}:{request_data.get('_delegation_token_compact')}".encode()
                ).hexdigest()

            await create_soc_alert(
                workspace_id=workspace.id,
                violation=_most_severe(violations),
                task_id=uuid.UUID(request_data["task_id"]),
                risk_score=risk_score,
                chain_hash=_chain_hash,
                db=db,
            )
            await db.commit()
        except Exception:
            pass  # SOC alert creation failure must not affect the decision

    # ---------- Post-decision: IPS Auto-containment (new) ----------
    if violations and ips_mode == "block_and_suspend" and not request_data["_log_only"]:
        try:
            from a2a_firewall.detection.ips_signatures import get_violation_counter

            counter = get_violation_counter()
            worst_severity = max(
                (v.get("severity", "low") for v in violations),
                key=lambda s: {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(s, 0),
            )
            check = counter.record_violation(str(sender.id), worst_severity)

            if check["should_suspend"]:
                # Auto-suspend the agent
                from a2a_firewall.db.models import Agent as AgentModel

                agent_result = await db.execute(
                    select(AgentModel).where(AgentModel.id == sender.id)
                )
                agent_row = agent_result.scalar_one_or_none()
                if agent_row and agent_row.status != "suspended":
                    agent_row.status = "suspended"
                    add_audit_entry(
                        db,
                        workspace,
                        "agent.suspended",
                        "agent",
                        sender.id,
                        f"Suspended agent '{sender.name}' automatically: "
                        f"{check['critical_count']} critical violations in "
                        f"{counter.window_seconds / 60:.0f} minutes",
                        actor=FIREWALL,
                    )

                    # Create a P1 SOC alert for the auto-suspension
                    try:
                        suspension_alert = SOCAlert(
                            workspace_id=workspace.id,
                            task_id=uuid.UUID(request_data["task_id"]),
                            severity="P1",
                            status="new",
                            title=f"Agent Auto-Suspended: {sender.name}",
                            description=(
                                f"Agent exceeded critical violation threshold "
                                f"({check['critical_count']}/{counter.critical_threshold} "
                                f"in {counter.window_seconds / 60:.0f}min window). "
                                f"Use POST /v1/ips/agents/{sender.id}/reinstate to lift suspension."
                            ),
                            details={
                                "agent_id": str(sender.id),
                                "agent_name": sender.name,
                                "violation_count": check["violation_count"],
                                "critical_count": check["critical_count"],
                                "window_seconds": check["window_seconds"],
                                "auto_suspended": True,
                            },
                        )
                        db.add(suspension_alert)
                    except Exception:
                        pass

                    await db.commit()
        except Exception:
            pass  # Auto-containment failure must not affect the decision

    # ---------- Post-decision: Spend Ledger Recording ----------
    with contextlib.suppress(Exception):
        await record_spend_transaction(
            workspace_id=workspace.id,
            agent_id=sender.id,
            task_id=uuid.UUID(request_data["task_id"]),
            tokens=estimated_tokens,
            model_name=groq_result.get("model") if groq_result else None,
            operation="inspect",
            db=db,
        )

        # Track usage for tier limits
        await record_inspection_usage(
            workspace_id=workspace.id,
            llm_called=groq_called,
            payload_size=payload_size,
            db=db,
        )

    # ---------- Post-decision: Workflow state update & quarantine ----------
    await _update_workflow_state(request_data, workspace, db)

    await _emit_telemetry(
        result,
        request_data,
        sender,
        workspace,
        db,
        start,
        trace_events,
        violations=violations,
        signature_valid=signature_valid,
        delegation_chain=delegation_chain,
        delegation_depth=delegation_depth,
        groq_result=groq_result,
    )
    return result


async def _emit_telemetry(
    result: dict[str, Any],
    request_data: dict[str, Any],
    sender: Any,
    workspace: Any,
    db: AsyncSession,
    start: float,
    trace_events: list[dict[str, Any]],
    violations: list[dict[str, Any]],
    signature_valid: bool = True,
    delegation_chain: list[str] | None = None,
    delegation_depth: int = 0,
    groq_result: dict[str, Any] | None = None,
) -> None:
    """Emit a structured telemetry event for the correlation engine."""
    total_ms = int((time.monotonic() - start) * 1000)
    event_type = "a2a.inspection"
    if not signature_valid:
        event_type = "a2a.identity_failure"
    elif any(v.get("layer") == "delegation" for v in violations):
        event_type = "a2a.scope_violation"

    event = TelemetryRow(
        event_id=str(uuid.uuid4()),
        event_type=event_type,
        workspace_id=workspace.id,
        sender_agent_id=sender.id,
        receiver_agent_id=as_uuid(request_data.get("receiver_agent_id")),
        task_type=request_data.get("task_type"),
        decision=_outcome(request_data, result["decision"])["decision"],
        risk_score=result.get("risk_score", 0.0),
        violations=violations,
        delegation_chain=delegation_chain or [],
        delegation_depth=delegation_depth,
        message_hash=result.get("trace_id"),
        chain_hash=None,
        # None: the message was not signed
        signature_valid=signature_valid
        if request_data.get("sender_signature") or not signature_valid
        else None,
        latency_ms=total_ms,
        groq_called=bool(groq_result and groq_result.get("called")),
        groq_rationale=groq_result.get("rationale") if groq_result else None,
        otel_trace_id=request_data.get("trace_id"),
        otel_span_id=request_data.get("parent_span_id"),
    )
    db.add(event)
    await db.commit()


def _most_severe(violations: list[dict[str, Any]]) -> dict[str, Any]:
    severity = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    return max(violations, key=lambda v: severity.get(v.get("severity", "low"), 0))


def _reason(
    decision: str, rule_result: dict[str, Any], violations: list[dict[str, Any]]
) -> str | None:
    """What the sender of a message that was stopped is told, next to the violations."""
    if decision == "allow":
        return None
    if rule_result.get("matched_rule_action") == decision:
        return str(rule_result["matched_rule_reason"])
    if decision == "review":
        return None  # the violations say it, and a person looks at it
    return _most_severe(violations)["violation_type"] if violations else "risk_threshold_exceeded"


async def _save_and_return(
    decision: str,
    reason: str | None,
    req: dict[str, Any],
    sender: Any,
    workspace: Any,
    payload_hash: str,
    payload_size: int,
    risk_score: float,
    violations: list[dict[str, Any]],
    groq_result: dict[str, Any] | None,
    groq_called: bool,
    matched_rule_id: str | None,
    start: float,
    db: AsyncSession,
    trace_id: str,
    parent_span_id: str,
    trace_events: list[dict[str, Any]],
    groq_model: str | None = None,
) -> dict[str, Any]:
    task_id = uuid.UUID(req["task_id"])
    total_ms = int((time.monotonic() - start) * 1000)
    log_only = req.get("_log_only", False)
    outcome = _outcome(req, decision)
    review_token: str | None = None
    if decision == "review" and not log_only:  # nobody is waiting for an answer in log-only mode
        review_token = secrets.token_urlsafe(32)
    if log_only and decision != "allow":
        trace_events.append(
            {
                "name": "firewall.log_only",
                "span_id": uuid.uuid4().hex,
                "parent_span_id": parent_span_id,
                "duration_ms": 0,
                "attributes": {"decision": decision, "allowed": True},
            }
        )

    # Resolve declared_intent and intent_drift_score from request_data extras
    # (set by run_inspection before calling _save_and_return)
    _declared_intent = req.get("_declared_intent")
    _intent_drift_score = req.get("_intent_drift_score")

    task = Task(
        id=task_id,
        workspace_id=workspace.id,
        root_task_id=uuid.UUID(req.get("root_task_id") or str(task_id)),
        parent_task_id=uuid.UUID(req["parent_task_id"]) if req.get("parent_task_id") else None,
        depth=req.get("depth", 0),
        sender_id=sender.id,
        receiver_id=uuid.UUID(req["receiver_agent_id"]),
        task_type=req["task_type"],
        schema_version=req.get("schema_version", "v1"),
        resource_type=req.get("resource_type"),
        resource_id=req.get("resource_id"),
        action=req.get("action"),
        payload=req["payload"],
        payload_hash=payload_hash,
        payload_size_bytes=payload_size,
        risk_score=risk_score,
        **outcome,
        decision_reason=reason,
        matched_rule_id=uuid.UUID(matched_rule_id) if matched_rule_id else None,
        groq_called=groq_called,
        groq_model=groq_model,
        groq_injection_detected=groq_result.get("injection_detected") if groq_result else None,
        groq_hallucination_flags=groq_result.get("hallucination_flags") if groq_result else None,
        groq_risk_delta=groq_result.get("risk_score_delta") if groq_result else None,
        groq_rationale=groq_result.get("rationale") if groq_result else None,
        groq_latency_ms=groq_result.get("latency_ms") if groq_result else None,
        total_latency_ms=total_ms,
        trace_id=trace_id,
        span_id=parent_span_id,
        declared_intent=_declared_intent,
        intent_drift_score=_intent_drift_score,
    )
    db.add(task)
    await db.flush()

    _VALID_DB_LAYERS = {"schema", "rule", "semantic", "policy"}
    for v in violations:
        raw_layer = v.get("layer", "rule")
        db_layer = raw_layer if raw_layer in _VALID_DB_LAYERS else "rule"
        db.add(
            Violation(
                workspace_id=workspace.id,
                task_id=task_id,
                layer=db_layer,
                violation_type=v["violation_type"],
                severity=v.get("severity", "medium"),
                details=v.get("details", {}),
            )
        )

    # Record DelegationChain entry if delegation_token was supplied
    _delegation_token_compact = req.get("_delegation_token_compact")
    if _delegation_token_compact:
        receiver_id = uuid.UUID(req["receiver_agent_id"])
        _parent_caveats = req.get("_parent_caveats", [])
        _delegation_depth = req.get("_delegation_depth", 0)
        _delegation_sig_valid = req.get("_delegation_signature_valid", True)
        _chain_hash = hashlib.sha256(f"{task_id}:{_delegation_token_compact}".encode()).hexdigest()

        db.add(
            DelegationChain(
                workspace_id=workspace.id,
                task_id=task_id,
                sender_agent_id=sender.id,
                receiver_agent_id=receiver_id,
                delegation_depth=_delegation_depth,
                caveats=_parent_caveats,
                delegation_token=_delegation_token_compact,
                signature_valid=_delegation_sig_valid,
                chain_hash=_chain_hash,
            )
        )

    if decision == "review" and review_token:
        from a2a_firewall.core.network_security import validate_callback_url

        callback_url = req.get("review_callback_url")
        if not callback_url and isinstance(req.get("metadata"), dict):
            callback_url = req["metadata"].get("review_callback_url")
        if callback_url:
            is_valid, reason = validate_callback_url(callback_url)
            if not is_valid:
                logger.warning(
                    "Dropping unsafe review_callback_url '%s' for task %s: %s",
                    callback_url,
                    task_id,
                    reason,
                )
                callback_url = None
        db.add(
            ReviewItem(
                workspace_id=workspace.id,
                task_id=task_id,
                review_token=review_token,
                review_callback_url=callback_url,
                expires_at=datetime.now(UTC) + timedelta(minutes=30),
            )
        )

    for ev in trace_events:
        db.add(
            TraceEvent(
                workspace_id=workspace.id,
                task_id=task_id,
                trace_id=trace_id,
                span_id=ev["span_id"],
                parent_span_id=ev["parent_span_id"],
                event_name=ev["name"],
                attributes=ev["attributes"],
                duration_ms=ev["duration_ms"],
            )
        )

    # ---------- Decision Evidence Envelope (signed, replayable) ----------
    evidence: EvidenceEnvelopeRow | None = None
    try:
        from a2a_firewall.core.evidence import (
            build_decision_envelope,
            workspace_root_public_key_hex,
        )

        envelope = build_decision_envelope(
            workspace_id=str(workspace.id),
            task_id=str(task_id),
            decision=outcome["decision"],
            reason=f"Passed in log-only mode. Would be: {decision} ({reason or 'see the violations'})"
            if log_only and decision != "allow"
            else reason,
            risk_score=risk_score,
            violations=violations,
            input_hashes={"payload": payload_hash, "task_id": str(task_id)},
            trace_events=trace_events,
            delegation_chain=req.get("_parent_caveats", []) or [],
            model_evaluator_identity=groq_model,
        )
        env_dict = envelope.to_dict()
        pub = workspace_root_public_key_hex(str(workspace.id))
        evidence = EvidenceEnvelopeRow(
            workspace_id=workspace.id,
            task_id=task_id,
            decision_id=envelope.decision_id,
            envelope_version=envelope.envelope_version,
            final_action=envelope.final_action,
            risk_score=envelope.risk_aggregation.get("final_risk_score", risk_score),
            envelope=env_dict,
            signature=envelope.signature,
            signer_public_key=pub,
        )
        db.add(evidence)
    except Exception:
        evidence = None  # evidence failure must never break the decision path

    # ---------- STIX / TAXII Auto-Publish (if violations present) ----------
    threats = [v for v in violations if v["violation_type"] not in _NOT_THREATS]
    if threats and getattr(settings, "TAXII_ENABLED", True):
        try:
            from a2a_firewall.core.stix_converter import violations_to_stix_bundle
            from a2a_firewall.core.taxii_server import add_objects, ensure_default_collections

            await ensure_default_collections(workspace.id, db)
            bundle = violations_to_stix_bundle(
                threats,
                req,
                outcome["decision"],
                risk_score,
                str(workspace.id),
                getattr(workspace, "name", ""),
            )
            await add_objects(
                workspace.id,
                "violations",
                bundle.get("objects", []),
                db,
                source="firewall-inspection",
                commit=False,
            )
        except Exception:
            pass  # STIX auto-publish failure must never break the decision path

    await db.commit()
    return {
        "task_id": str(task_id),
        "decision": decision,
        # "review" means wait for a human, never proceed.
        "allowed_to_proceed": decision == "allow",
        "risk_score": risk_score,
        "violations": violations,
        "review_token": review_token,
        "block_reason": reason,
        "latency_ms": total_ms,
        "trace_id": trace_id,
        "evidence_id": f"decision-{task_id}" if evidence is not None else None,
    }


async def _update_workflow_state(
    request_data: dict[str, Any],
    workspace: Any,
    db: AsyncSession,
) -> None:
    """Update the state of the workflow a task belongs to.

    Recomputes the workflow graph (all tasks sharing the root id) and its anomalies.
    A new critical anomaly quarantines the workflow. One that was already there does
    not, so a workflow that someone released stays released.
    """
    root_id = as_uuid(request_data.get("root_task_id") or request_data.get("task_id"))
    if root_id is None:
        return
    try:
        # In a savepoint: a failure here must not undo or break the decision
        async with db.begin_nested():
            nodes = await load_workflow(db, workspace.id, root_id)
            if not nodes:
                return
            state = compute_workflow_state(nodes, root_task_id=str(root_id))
            anomalies = [a.to_dict() for a in state.anomalies]

            existing = await db.execute(
                select(WorkflowInstance).where(
                    WorkflowInstance.workspace_id == workspace.id,
                    WorkflowInstance.root_task_id == root_id,
                )
            )
            row = existing.scalar_one_or_none()
            if row is None:
                row = WorkflowInstance(
                    workspace_id=workspace.id, root_task_id=root_id, quarantined=False, anomalies=[]
                )
                db.add(row)
            critical = [
                a for a in anomalies if a["severity"] == "critical" and a not in row.anomalies
            ]
            row.node_count = state.node_count
            row.depth = state.depth
            row.cumulative_risk = state.cumulative_risk
            row.cumulative_exposure = state.cumulative_exposure
            row.distinct_agents = state.distinct_agents
            row.anomalies = anomalies
            if critical and not row.quarantined and not request_data.get("_log_only"):
                row.quarantined = True
                found = ", ".join(sorted({a["anomaly_type"].replace("_", " ") for a in critical}))
                add_audit_entry(
                    db,
                    workspace,
                    "workflow.quarantined",
                    "workflow",
                    root_id,
                    f"Quarantined a workflow of {state.node_count} tasks automatically: {found}",
                    {"anomalies": critical},
                    actor=FIREWALL,
                )
                db.add(
                    SOCAlert(
                        workspace_id=workspace.id,
                        task_id=as_uuid(request_data.get("task_id")),
                        severity="P2",
                        status="new",
                        title="Workflow Quarantined Automatically",
                        description=(
                            f"Found: {found}. Every further message in this workflow is "
                            "blocked until someone releases it on the Workflows page."
                        ),
                        details={"root_task_id": str(root_id), "anomalies": critical},
                    )
                )
        await db.commit()
    except Exception:
        logger.exception("Could not update the state of workflow %s", root_id)


async def _rate_limit_response(
    req: dict[str, Any],
    sender: Any,
    workspace: Any,
    db: AsyncSession,
    trace_events: list[dict[str, Any]],
    scope: str,
    current_count: int,
) -> dict[str, Any]:
    """Persist a synthetic 'block / rate_limit_exceeded' task and trace events.

    Skips the full inspection pipeline but still writes a Task row, the rate
    limit trace event, and a violation so the dashboard shows the throttling.
    """
    start = time.monotonic()
    task_id = uuid.UUID(req["task_id"])
    payload_str = json.dumps(req["payload"], sort_keys=True)
    payload_hash = hashlib.sha256(payload_str.encode()).hexdigest()
    payload_size = len(payload_str.encode())
    trace_id = cast(str, req.get("trace_id") or uuid.uuid4().hex)
    parent_span_id = cast(str, req.get("parent_span_id") or uuid.uuid4().hex)
    total_ms = int((time.monotonic() - start) * 1000)

    violations = [
        {
            "layer": "rule",
            "violation_type": f"{scope}_rate_limit_exceeded",
            "severity": "high",
            "details": {"scope": scope, "current_count": current_count},
        }
    ]

    task = Task(
        id=task_id,
        workspace_id=workspace.id,
        root_task_id=uuid.UUID(req.get("root_task_id") or str(task_id)),
        parent_task_id=uuid.UUID(req["parent_task_id"]) if req.get("parent_task_id") else None,
        depth=req.get("depth", 0),
        sender_id=sender.id,
        receiver_id=uuid.UUID(req["receiver_agent_id"]),
        task_type=req["task_type"],
        schema_version=req.get("schema_version", "v1"),
        resource_type=req.get("resource_type"),
        resource_id=req.get("resource_id"),
        action=req.get("action"),
        payload=req["payload"],
        payload_hash=payload_hash,
        payload_size_bytes=payload_size,
        risk_score=1.0,
        **_outcome(req, "block"),
        decision_reason=f"{scope}_rate_limit_exceeded",
        groq_called=False,
        total_latency_ms=total_ms,
        trace_id=trace_id,
        span_id=parent_span_id,
    )
    db.add(task)
    _VALID_DB_LAYERS = {"schema", "rule", "semantic", "policy"}
    for v in violations:
        raw_layer = v.get("layer", "rule")
        db_layer = raw_layer if raw_layer in _VALID_DB_LAYERS else "rule"
        db.add(
            Violation(
                workspace_id=workspace.id,
                task_id=task_id,
                layer=db_layer,
                violation_type=v["violation_type"],
                severity=v.get("severity", "medium"),
                details=v.get("details", {}),
            )
        )
    for ev in trace_events:
        db.add(
            TraceEvent(
                workspace_id=workspace.id,
                task_id=task_id,
                trace_id=trace_id,
                span_id=ev["span_id"],
                parent_span_id=ev["parent_span_id"],
                event_name=ev["name"],
                attributes=ev["attributes"],
                duration_ms=ev["duration_ms"],
            )
        )
    await db.commit()
    return {
        "task_id": str(task_id),
        "decision": "block",
        "allowed_to_proceed": False,
        "risk_score": 1.0,
        "violations": violations,
        "review_token": None,
        "block_reason": f"{scope}_rate_limit_exceeded",
        "latency_ms": total_ms,
        "trace_id": trace_id,
        "evidence_id": None,
    }


async def _replay_response(
    cached: Task,
    db: AsyncSession,
    trace_id: str,
    parent_span_id: str,
    trace_events: list[dict[str, Any]],
) -> dict[str, Any]:
    """Return the original decision for a replayed task_id, with the same review_token if pending."""
    review_token: str | None = None
    # What passed in log-only mode does not pass again once the firewall enforces
    decision = cached.would_decide or cached.decision
    if decision == "review":
        result = await db.execute(select(ReviewItem).where(ReviewItem.task_id == cached.id))
        ri = result.scalar_one_or_none()
        review_token = ri.review_token if ri and ri.status == "pending" else None
        # Once a human has decided, a retry of the same request gets that decision.
        if ri and ri.status == "approved":
            decision = "allow"
        elif ri is None or ri.status == "rejected":
            decision = "block"

    return {
        "task_id": str(cached.id),
        "decision": decision,
        "allowed_to_proceed": decision == "allow",
        "risk_score": cached.risk_score,
        "violations": [],
        "review_token": review_token,
        "block_reason": cached.decision_reason,
        "evidence_id": f"decision-{cached.id}",
        "latency_ms": 0,
        "trace_id": trace_id,
        "idempotent_replay": True,
    }
