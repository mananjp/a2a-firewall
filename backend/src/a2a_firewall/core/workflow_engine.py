"""Stateful workflow security engine.

Evaluates the *entire* workflow graph (all tasks sharing a ``root_task_id``),
not just a single inspection. It detects attacker-oriented anomalies that are
invisible at the per-request layer:

- **Circular delegation** (critical): a task that is its own ancestor. No honest
  sender produces that.
- **Delegation loop**: agents handing the same kind of task back and forth in one
  chain of tasks.
- **Fan-out explosion**: a workflow that fans out to an unusually large number of
  distinct descendants (resource exhaustion / task injection).
- **Privilege accumulation**: high cumulative risk with repeated high-risk blocks.

It also scores cumulative risk and cumulative data exposure across the whole
workflow. A critical anomaly quarantines the workflow; see
``core/workflow_quarantine`` for what that stops.

This module is intentionally **pure** (no DB, no I/O) so the anomaly rules are
unit-testable in isolation. The DB-persistence + API layer wraps it.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from typing import Any

# Why a message was refused because its workflow is quarantined
WORKFLOW_QUARANTINED = "workflow_quarantined"

# Default anomaly thresholds (tunable per deployment via config).
DEFAULT_FANOUT_LIMIT = 12
# Same sender, receiver and kind of task, this often in one chain of tasks
DEFAULT_LOOP_LIMIT = 3
DEFAULT_PRIVILEGE_ACCUMULATION_LIMIT = 0.9


@dataclass
class WorkflowNode:
    """A single task node within a workflow, as seen by the engine."""

    task_id: str
    agent_id: str
    parent_task_id: str | None
    depth: int = 0
    risk_score: float = 0.0
    decision: str | None = None
    resource_type: str | None = None
    action: str | None = None
    task_type: str | None = None
    capabilities: list[str] = field(default_factory=list)
    # The delegating/receiving agent pair for this hop. ``agent_id`` is the
    # canonical actor field used by the anomaly rules above; these two are
    # emitted for consumers that render the delegation edge.
    sender_agent_id: str | None = None
    receiver_agent_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "agent_id": self.agent_id,
            "parent_task_id": self.parent_task_id,
            "depth": self.depth,
            "risk_score": self.risk_score,
            "decision": self.decision,
            "resource_type": self.resource_type,
            "action": self.action,
            "task_type": self.task_type,
            "capabilities": self.capabilities,
            "sender_agent_id": self.sender_agent_id or self.agent_id,
            "receiver_agent_id": self.receiver_agent_id or self.agent_id,
        }


@dataclass
class WorkflowAnomaly:
    """A detected anomaly in the workflow graph."""

    # circular_delegation | delegation_loop | fan_out_explosion | privilege_accumulation
    anomaly_type: str
    severity: str
    description: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        # Keyed on ``anomaly_type`` (the dataclass field name) so the persisted
        # JSONB payload and the API response agree, and so API consumers can
        # rely on one key rather than two aliases.
        return {
            "anomaly_type": self.anomaly_type,
            "severity": self.severity,
            "description": self.description,
            "details": self.details,
        }


@dataclass
class WorkflowState:
    """The computed state of a whole workflow."""

    root_task_id: str
    node_count: int
    depth: int
    cumulative_risk: float
    cumulative_exposure: int  # count of distinct resources touched
    distinct_agents: int
    distinct_tasks: int
    anomalies: list[WorkflowAnomaly] = field(default_factory=list)
    quarantined: bool = False

    @property
    def healthy(self) -> bool:
        return not any(a.severity == "critical" for a in self.anomalies)

    def to_dict(self) -> dict[str, Any]:
        return {
            "root_task_id": self.root_task_id,
            "node_count": self.node_count,
            "depth": self.depth,
            "cumulative_risk": round(self.cumulative_risk, 4),
            "cumulative_exposure": self.cumulative_exposure,
            "distinct_agents": self.distinct_agents,
            "distinct_tasks": self.distinct_tasks,
            "quarantined": self.quarantined,
            "anomalies": [a.to_dict() for a in self.anomalies],
        }


def compute_workflow_state(
    nodes: list[WorkflowNode],
    *,
    root_task_id: str | None = None,
    fanout_limit: int = DEFAULT_FANOUT_LIMIT,
    privilege_accumulation_limit: float = DEFAULT_PRIVILEGE_ACCUMULATION_LIMIT,
) -> WorkflowState:
    """Compute the state/anomalies of a workflow given its nodes.

    ``nodes`` is the full set of tasks sharing a root task id (any order).
    The engine reconstructs the tree, walks it, and flags anomalies.
    """
    if not nodes:
        return WorkflowState(
            root_task_id=root_task_id or "",
            node_count=0,
            depth=0,
            cumulative_risk=0.0,
            cumulative_exposure=0,
            distinct_agents=0,
            distinct_tasks=0,
        )

    root_task_id = root_task_id or nodes[0].task_id
    depth = max((n.depth for n in nodes), default=0)

    # --- basic aggregates ---
    distinct_agents = {n.agent_id for n in nodes}
    resources = {f"{n.resource_type}:{n.action}" for n in nodes if n.resource_type}
    cumulative_risk = min(1.0, sum(max(0.0, n.risk_score or 0.0) for n in nodes) * 0.5)
    cumulative_exposure = len(resources)

    anomalies: list[WorkflowAnomaly] = []

    # --- fan-out explosion: count distinct children per parent ---
    parent_to_children: dict[str, list[WorkflowNode]] = {}
    for n in nodes:
        if n.parent_task_id:
            parent_to_children.setdefault(n.parent_task_id, []).append(n)
    for parent, children in parent_to_children.items():
        if len(children) > fanout_limit:
            anomalies.append(
                WorkflowAnomaly(
                    anomaly_type="fan_out_explosion",
                    severity="high",
                    description=f"Workflow fans out to {len(children)} children under task {parent}.",
                    details={"parent_task_id": parent, "child_count": len(children)},
                )
            )

    # --- circular delegation: a node whose parent chain loops back on itself ---
    parent_of = {n.task_id: n.parent_task_id for n in nodes}
    for start in nodes:
        seen: set[str] = set()
        cursor = start.parent_task_id
        while cursor:
            if cursor == start.task_id or cursor in seen:
                anomalies.append(
                    WorkflowAnomaly(
                        anomaly_type="circular_delegation",
                        severity="critical",
                        description=(
                            f"Task {start.task_id} participates in a circular "
                            "delegation chain (its ancestors loop back on it)."
                        ),
                        details={"task_id": start.task_id, "agent_id": start.agent_id},
                    )
                )
                break
            seen.add(cursor)
            cursor = parent_of.get(cursor)

    # --- delegation loop: agents handing the same kind of task back and forth ---
    # Not critical: a long conversation looks the same, so a person has to judge.
    by_id = {n.task_id: n for n in nodes}
    common = Counter(_hand_over(n) for n in nodes)
    for n in nodes:
        if common[_hand_over(n)] >= DEFAULT_LOOP_LIMIT and _is_loop(n, by_id):
            anomalies.append(
                WorkflowAnomaly(
                    anomaly_type="delegation_loop",
                    severity="high",
                    description=(
                        f"The same hand-over happened {DEFAULT_LOOP_LIMIT} times or more in one "
                        "chain of tasks. The agents may be stuck in a loop."
                    ),
                    details={
                        "sender_agent_id": n.sender_agent_id or n.agent_id,
                        "receiver_agent_id": n.receiver_agent_id,
                        "task_type": n.task_type,
                    },
                )
            )
            break

    # --- privilege accumulation: cumulative risk high + multiple blocked highs ---
    high_severity_blocks = sum(
        1 for n in nodes if n.decision == "block" and (n.risk_score or 0.0) > 0.5
    )
    if cumulative_risk >= privilege_accumulation_limit - 1e-9 and high_severity_blocks >= 2:
        anomalies.append(
            WorkflowAnomaly(
                anomaly_type="privilege_accumulation",
                severity="high",
                description="Workflow shows privilege accumulation: high cumulative risk with repeated high-severity blocks.",
                details={
                    "cumulative_risk": round(cumulative_risk, 4),
                    "high_severity_blocks": high_severity_blocks,
                },
            )
        )

    return WorkflowState(
        root_task_id=root_task_id,
        node_count=len(nodes),
        depth=depth,
        cumulative_risk=cumulative_risk,
        cumulative_exposure=cumulative_exposure,
        distinct_agents=len(distinct_agents),
        distinct_tasks=len(nodes),
        anomalies=anomalies,
    )


def _hand_over(node: WorkflowNode) -> tuple[str, str | None, str | None]:
    return node.sender_agent_id or node.agent_id, node.receiver_agent_id, node.task_type


def _is_loop(last: WorkflowNode, by_id: dict[str, WorkflowNode]) -> bool:
    """Whether the tasks leading to ``last`` repeat its hand-over too often."""
    times, seen = 0, set[str]()
    node: WorkflowNode | None = last if last.receiver_agent_id else None
    while node and node.task_id not in seen and times < DEFAULT_LOOP_LIMIT:
        seen.add(node.task_id)
        times += _hand_over(node) == _hand_over(last)
        node = by_id.get(node.parent_task_id or "")
    return times >= DEFAULT_LOOP_LIMIT


def should_quarantine(state: WorkflowState) -> bool:
    """Whether a workflow should be quarantined based on its anomalies."""
    return any(a.severity == "critical" for a in state.anomalies)


def node_from_task(task: Any) -> WorkflowNode:
    """Project a SQLAlchemy ``Task`` row into a :class:`WorkflowNode`."""
    # Refused because of the quarantine, not because of what it said
    refused = getattr(task, "decision_reason", None) == WORKFLOW_QUARANTINED
    return WorkflowNode(
        task_id=str(task.id),
        agent_id=str(task.sender_id),
        parent_task_id=str(task.parent_task_id) if task.parent_task_id else None,
        depth=int(task.depth or 0),
        risk_score=0.0 if refused else float(task.risk_score or 0.0),
        decision=task.decision,
        resource_type=task.resource_type,
        action=task.action,
        task_type=task.task_type,
        capabilities=getattr(getattr(task, "payload", None) or {}, "capabilities", [])
        if isinstance(getattr(task, "payload", None), dict)
        else [],
        sender_agent_id=str(task.sender_id),
        # ``receiver_id`` is a real column on Task, but getattr keeps this
        # projection total for row-like objects that omit it.
        receiver_agent_id=(
            str(receiver) if (receiver := getattr(task, "receiver_id", None)) else None
        ),
    )
