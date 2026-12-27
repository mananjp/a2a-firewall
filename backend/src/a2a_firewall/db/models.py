import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped

from a2a_firewall.db.database import Base


def _now() -> datetime:
    """The time with its time zone: without one, the database driver takes it as local time."""
    return datetime.now(UTC)


class Workspace(Base):
    __tablename__ = "workspaces"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    name: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    admin_email: Mapped[str] = Column(String, nullable=False, unique=True)  # type: ignore[assignment]
    api_key_hash: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    # Null: the key is from a version that handed out a new one at every sign-in
    api_key_created_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), nullable=True, default=lambda: datetime.now(UTC)
    )
    password_hash: Mapped[str | None] = Column(  # type: ignore[assignment]
        String, nullable=True
    )  # Argon2id hash, nullable for legacy rows
    fail_mode: Mapped[str | None] = Column(String, default="closed")  # type: ignore[assignment]
    groq_threshold: Mapped[float | None] = Column(Float, default=0.3)  # type: ignore[assignment]
    block_threshold: Mapped[float | None] = Column(Float, default=0.8)  # type: ignore[assignment]
    review_threshold: Mapped[float | None] = Column(Float, default=0.5)  # type: ignore[assignment]
    default_deny: Mapped[bool | None] = Column(Boolean, default=True)  # type: ignore[assignment]
    # Security expansion: compliance & IPS
    jurisdiction: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]  # e.g. "IN", "EU", "US-CA"

    industry: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]  # e.g. "banking", "healthcare"

    compliance_frameworks: Mapped[Any] = Column(JSONB, default=list)  # type: ignore[assignment]  # e.g. ["RBI", "DPDP"]

    ips_mode: Mapped[str | None] = Column(  # type: ignore[assignment]
        String, default="block"
    )  # monitor | block | block_and_suspend
    # enforce | log_only: say what would be stopped, but let every message pass
    enforcement: Mapped[str] = Column(  # type: ignore[assignment]
        String, default="enforce", server_default="enforce", nullable=False
    )
    # Set while someone has stopped all agents of the workspace
    agents_stopped_at: Mapped[datetime | None] = Column(DateTime(timezone=True), nullable=True)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]


class Agent(Base):
    __tablename__ = "agents"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    description: Mapped[str | None] = Column(Text)  # type: ignore[assignment]
    api_key_hash: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    status: Mapped[str | None] = Column(String, default="active")  # type: ignore[assignment]
    capabilities: Mapped[Any] = Column(JSONB, default=list)  # type: ignore[assignment]
    owner: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]  # the person who answers for it
    purpose: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    autonomy: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]  # suggests | asks_first | acts_alone
    metadata_: Mapped[Any] = Column("metadata", JSONB, default=dict)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]


class TaskSchema(Base):
    __tablename__ = "task_schemas"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    task_type: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    version: Mapped[str | None] = Column(String, default="v1")  # type: ignore[assignment]
    json_schema: Mapped[Any] = Column(JSONB, nullable=False)  # type: ignore[assignment]
    is_active: Mapped[bool | None] = Column(Boolean, default=True)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]


class AgentPermission(Base):
    __tablename__ = "agent_permissions"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    sender_id: Mapped[uuid.UUID | None] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("agents.id", ondelete="CASCADE"), nullable=True
    )
    receiver_id: Mapped[uuid.UUID | None] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("agents.id", ondelete="CASCADE"), nullable=True
    )
    task_type: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    allowed: Mapped[bool | None] = Column(Boolean, default=True)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]


class ResourcePermission(Base):
    __tablename__ = "resource_permissions"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    agent_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False
    )
    resource_type: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    action: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    allowed: Mapped[bool | None] = Column(Boolean, default=True)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]


class PolicyRule(Base):
    __tablename__ = "policy_rules"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    priority: Mapped[int] = Column(Integer, nullable=False)  # type: ignore[assignment]
    name: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    description: Mapped[str | None] = Column(Text)  # type: ignore[assignment]
    sender_id: Mapped[uuid.UUID | None] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("agents.id"), nullable=True
    )
    receiver_id: Mapped[uuid.UUID | None] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("agents.id"), nullable=True
    )
    task_type: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    condition_expr: Mapped[Any] = Column(JSONB, nullable=True)  # type: ignore[assignment]
    action: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    block_reason: Mapped[str | None] = Column(Text, nullable=True)  # type: ignore[assignment]
    is_active: Mapped[bool | None] = Column(Boolean, default=True)  # type: ignore[assignment]
    framework_tag: Mapped[str | None] = Column(  # type: ignore[assignment]
        String, nullable=True
    )  # compliance framework, e.g. "RBI", "PCI-DSS"
    created_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]


class Task(Base):
    __tablename__ = "tasks"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id"), nullable=False
    )
    root_task_id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), nullable=False)  # type: ignore[assignment]
    parent_task_id: Mapped[uuid.UUID | None] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("tasks.id"), nullable=True
    )
    depth: Mapped[int | None] = Column(Integer, default=0)  # type: ignore[assignment]
    sender_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("agents.id"), nullable=False
    )
    receiver_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("agents.id"), nullable=False
    )
    task_type: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    schema_version: Mapped[str | None] = Column(String, default="v1")  # type: ignore[assignment]
    resource_type: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    resource_id: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    action: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    payload: Mapped[Any] = Column(JSONB, nullable=False)  # type: ignore[assignment]
    payload_hash: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    payload_size_bytes: Mapped[int] = Column(Integer, nullable=False)  # type: ignore[assignment]
    risk_score: Mapped[float | None] = Column(Float, default=0.0)  # type: ignore[assignment]
    decision: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    # In log-only mode: what the decision would have been. The message passed.
    would_decide: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    decision_reason: Mapped[str | None] = Column(Text)  # type: ignore[assignment]
    matched_rule_id: Mapped[uuid.UUID | None] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("policy_rules.id"), nullable=True
    )
    groq_called: Mapped[bool | None] = Column(Boolean, default=False)  # type: ignore[assignment]
    groq_model: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    groq_injection_detected: Mapped[bool | None] = Column(Boolean, nullable=True)  # type: ignore[assignment]
    groq_hallucination_flags: Mapped[Any] = Column(JSONB, nullable=True)  # type: ignore[assignment]
    groq_risk_delta: Mapped[float | None] = Column(Float, nullable=True)  # type: ignore[assignment]
    groq_rationale: Mapped[str | None] = Column(Text, nullable=True)  # type: ignore[assignment]
    groq_latency_ms: Mapped[int | None] = Column(Integer, nullable=True)  # type: ignore[assignment]
    total_latency_ms: Mapped[int | None] = Column(Integer, nullable=True)  # type: ignore[assignment]
    trace_id: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    span_id: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    declared_intent: Mapped[str | None] = Column(  # type: ignore[assignment]
        Text, nullable=True
    )  # root task's purpose statement
    intent_drift_score: Mapped[float | None] = Column(  # type: ignore[assignment]
        Float, nullable=True
    )  # 0.0–1.0 semantic drift from root intent
    created_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]


class Violation(Base):
    __tablename__ = "violations"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id"), nullable=False
    )
    task_id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), ForeignKey("tasks.id"), nullable=False)  # type: ignore[assignment]
    layer: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    violation_type: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    severity: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    details: Mapped[Any] = Column(JSONB, nullable=False)  # type: ignore[assignment]
    resolved: Mapped[bool | None] = Column(Boolean, default=False)  # type: ignore[assignment]
    resolved_by: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    resolved_at: Mapped[datetime | None] = Column(DateTime(timezone=True), nullable=True)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]


class ReviewItem(Base):
    __tablename__ = "review_items"
    __table_args__ = (Index("ix_review_items_workspace_status", "workspace_id", "status"),)
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id"), nullable=False
    )
    task_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("tasks.id"), unique=True, nullable=False
    )
    review_token: Mapped[str] = Column(String, unique=True, nullable=False)  # type: ignore[assignment]
    status: Mapped[str | None] = Column(String, default="pending")  # type: ignore[assignment]
    reviewer_notes: Mapped[str | None] = Column(Text, nullable=True)  # type: ignore[assignment]
    review_callback_url: Mapped[str | None] = Column(Text, nullable=True)  # type: ignore[assignment]
    decided_at: Mapped[datetime | None] = Column(DateTime(timezone=True), nullable=True)  # type: ignore[assignment]
    decided_by: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]  # email or credential
    expires_at: Mapped[datetime] = Column(DateTime(timezone=True), nullable=False)  # type: ignore[assignment]
    on_expire: Mapped[str | None] = Column(String, default="block")  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]


class TraceEvent(Base):
    __tablename__ = "trace_events"
    __table_args__ = (
        Index("ix_trace_events_task_id", "task_id"),
        Index(
            "ix_trace_events_signatures",
            "workspace_id",
            postgresql_where=text("event_name = 'firewall.ips_signatures'"),
        ),
    )
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id"), nullable=False
    )
    task_id: Mapped[uuid.UUID | None] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("tasks.id"), nullable=True
    )
    trace_id: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    span_id: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    parent_span_id: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    event_name: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    attributes: Mapped[Any] = Column(JSONB, default=dict)  # type: ignore[assignment]
    duration_ms: Mapped[int | None] = Column(Integer, nullable=True)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Identity & Delegation (new)
# ---------------------------------------------------------------------------


class AgentIdentity(Base):
    """Ed25519 identity record for each agent."""

    __tablename__ = "agent_identities"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    agent_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("agents.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    public_key: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]  # hex-encoded Ed25519 public key

    card_signature: Mapped[str] = Column(Text, nullable=False)  # type: ignore[assignment]  # signed agent card

    card_issued_at: Mapped[datetime] = Column(DateTime(timezone=True), nullable=False)  # type: ignore[assignment]
    card_expires_at: Mapped[datetime] = Column(DateTime(timezone=True), nullable=False)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]


class WorkspaceIdentity(Base):
    """Workspace root Ed25519 keypair (public key stored, private key never in DB)."""

    __tablename__ = "workspace_identities"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    root_public_key: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]  # hex-encoded Ed25519 public key

    root_hmac_key_hash: Mapped[str] = Column(  # type: ignore[assignment]
        String, nullable=False
    )  # SHA-256 of HMAC root key (for verification)
    created_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]


class DelegationChain(Base):
    """Records every delegation hop for audit and lineage."""

    __tablename__ = "delegation_chains"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    task_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("tasks.id", ondelete="CASCADE"), nullable=False
    )
    sender_agent_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("agents.id"), nullable=False
    )
    receiver_agent_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("agents.id"), nullable=False
    )
    delegation_depth: Mapped[int] = Column(Integer, nullable=False, default=0)  # type: ignore[assignment]
    caveats: Mapped[Any] = Column(JSONB, nullable=False, default=list)  # type: ignore[assignment]
    delegation_token: Mapped[str] = Column(  # type: ignore[assignment]
        Text, nullable=False
    )  # compact serialized DelegationToken
    signature_valid: Mapped[bool] = Column(Boolean, nullable=False, default=True)  # type: ignore[assignment]
    chain_hash: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    revoked_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), nullable=True
    )  # IPS: token revocation timestamp
    created_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]


class EvidenceEnvelopeRow(Base):
    """Signed, replayable decision evidence bundle (see core/evidence.py)."""

    __tablename__ = "evidence_envelopes"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    task_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("tasks.id", ondelete="CASCADE"), index=True, nullable=False
    )
    decision_id: Mapped[str] = Column(String, nullable=False, unique=True)  # type: ignore[assignment]
    envelope_version: Mapped[str] = Column(String, nullable=False, default="1.0")  # type: ignore[assignment]
    final_action: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    risk_score: Mapped[float] = Column(Float, nullable=False, default=0.0)  # type: ignore[assignment]
    envelope: Mapped[Any] = Column(JSONB, nullable=False)  # type: ignore[assignment]
    signature: Mapped[str] = Column(Text, nullable=False)  # type: ignore[assignment]
    signer_public_key: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now, index=True
    )


class WorkflowInstance(Base):
    """Aggregate state of a whole workflow (all tasks sharing a root task id)."""

    __tablename__ = "workflow_instances"
    __table_args__ = (
        UniqueConstraint(
            "workspace_id", "root_task_id", name="uq_workflow_instances_workspace_root"
        ),
        Index(
            "ix_workflow_instances_quarantined",
            "workspace_id",
            postgresql_where=text("quarantined"),
        ),
    )
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    # Chosen by the client, so not necessarily the id of a stored task
    root_task_id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), nullable=False)  # type: ignore[assignment]
    node_count: Mapped[int] = Column(Integer, default=0, nullable=False)  # type: ignore[assignment]
    depth: Mapped[int] = Column(Integer, default=0, nullable=False)  # type: ignore[assignment]
    cumulative_risk: Mapped[float] = Column(Float, default=0.0, nullable=False)  # type: ignore[assignment]
    cumulative_exposure: Mapped[int] = Column(Integer, default=0, nullable=False)  # type: ignore[assignment]
    distinct_agents: Mapped[int] = Column(Integer, default=0, nullable=False)  # type: ignore[assignment]
    anomalies: Mapped[Any] = Column(JSONB, default=list, nullable=False)  # type: ignore[assignment]
    quarantined: Mapped[bool] = Column(Boolean, default=False, nullable=False)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now
    )
    updated_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now, onupdate=_now
    )


class MemoryEntry(Base):
    """A persisted (post-inspection) shared-memory / RAG chunk."""

    __tablename__ = "memory_entries"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    content: Mapped[str] = Column(Text, nullable=False)  # type: ignore[assignment]  # stored (post-redaction) text
    content_hash: Mapped[str] = Column(  # type: ignore[assignment]
        String, nullable=False, index=True
    )
    source_agent_id: Mapped[uuid.UUID | None] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("agents.id", ondelete="SET NULL"), nullable=True
    )
    metadata_: Mapped[Any] = Column("metadata", JSONB, default=dict)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now
    )
    updated_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now, onupdate=_now
    )


class MemoryInspectionLog(Base):
    """Audit trail of every memory-write inspection (allow/redact/block)."""

    __tablename__ = "memory_inspection_log"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    agent_id: Mapped[uuid.UUID | None] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("agents.id", ondelete="SET NULL"), nullable=True
    )
    content_hash: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    action: Mapped[str] = Column(String, nullable=False, default="allow")  # type: ignore[assignment]
    blocked: Mapped[bool] = Column(Boolean, default=False, nullable=False)  # type: ignore[assignment]
    findings: Mapped[Any] = Column(JSONB, default=list, nullable=False)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now, index=True
    )


class MemoryRetrievalLog(Base):
    """Audit trail of memory/context retrievals (query → matched entries)."""

    __tablename__ = "memory_retrieval_log"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    agent_id: Mapped[uuid.UUID | None] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("agents.id", ondelete="SET NULL"), nullable=True
    )
    query_hash: Mapped[str] = Column(String, nullable=False, index=True)  # type: ignore[assignment]
    query_preview: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    matched_entry_ids: Mapped[Any] = Column(JSONB, default=list, nullable=False)  # type: ignore[assignment]
    result_count: Mapped[int] = Column(Integer, default=0, nullable=False)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now, index=True
    )


class TelemetryRow(Base):
    """Structured telemetry events for the correlation engine.

    Every inspection, identity failure, scope violation, and delegation event
    produces a row here. The correlation engine queries this table.
    """

    __tablename__ = "telemetry_events"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    event_id: Mapped[str] = Column(String, nullable=False, unique=True)  # type: ignore[assignment]
    event_type: Mapped[str] = Column(  # type: ignore[assignment]
        String, nullable=False
    )  # "a2a.inspection" | "a2a.identity_failure" | etc.
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    sender_agent_id: Mapped[uuid.UUID | None] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("agents.id"), nullable=True
    )
    receiver_agent_id: Mapped[uuid.UUID | None] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("agents.id"), nullable=True
    )
    task_type: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    decision: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    risk_score: Mapped[float | None] = Column(Float, default=0.0)  # type: ignore[assignment]
    violations: Mapped[Any] = Column(JSONB, default=list)  # type: ignore[assignment]
    delegation_chain: Mapped[Any] = Column(JSONB, default=list)  # type: ignore[assignment]
    delegation_depth: Mapped[int | None] = Column(Integer, default=0)  # type: ignore[assignment]
    message_hash: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    chain_hash: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    signature_valid: Mapped[bool | None] = Column(Boolean, nullable=True)  # type: ignore[assignment]
    cipher_suite: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    key_exchange: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    otel_trace_id: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    otel_span_id: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    latency_ms: Mapped[int | None] = Column(Integer, default=0)  # type: ignore[assignment]
    groq_called: Mapped[bool | None] = Column(Boolean, default=False)  # type: ignore[assignment]
    groq_rationale: Mapped[str | None] = Column(Text, nullable=True)  # type: ignore[assignment]
    # No longer written, as nothing reads it. Drop it once every server runs without it.
    payload_snapshot: Mapped[Any] = Column(JSONB, nullable=True)  # type: ignore[assignment]

    created_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Security Expansion: CVE / CVSS
# ---------------------------------------------------------------------------


class CVECache(Base):
    """Local cache of NVD CVE data to avoid rate-limiting."""

    __tablename__ = "cve_cache"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    cve_id: Mapped[str] = Column(String, nullable=False, unique=True, index=True)  # type: ignore[assignment]
    cvss_score: Mapped[float | None] = Column(Float, default=0.0)  # type: ignore[assignment]
    severity: Mapped[str] = Column(String, nullable=False, default="unknown")  # type: ignore[assignment]
    vector_string: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    description: Mapped[str | None] = Column(Text, nullable=True)  # type: ignore[assignment]
    published_date: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    fetched_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]


class AgentSoftwareInventory(Base):
    """Software/model/library stack each agent declares."""

    __tablename__ = "agent_software_inventory"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    agent_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False
    )
    component_name: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    component_version: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    cpe_string: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]  # CPE 2.3 format

    last_scanned_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now
    )


# ---------------------------------------------------------------------------
# Security Expansion: SOC Integration
# ---------------------------------------------------------------------------


class SOCAlert(Base):
    """SOC-facing triage object, separate from raw violations."""

    __tablename__ = "soc_alerts"
    __table_args__ = (
        Index("ix_soc_alerts_task_id", "task_id"),
        Index("ix_soc_alerts_source_violation_id", "source_violation_id"),
        Index("ix_soc_alerts_workspace_created", "workspace_id", "created_at"),
    )
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    source_violation_id: Mapped[uuid.UUID | None] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("violations.id", ondelete="SET NULL"), nullable=True
    )
    task_id: Mapped[uuid.UUID | None] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("tasks.id", ondelete="SET NULL"), nullable=True
    )
    severity: Mapped[str] = Column(String, nullable=False, default="P3")  # type: ignore[assignment]  # P1-P4

    status: Mapped[str] = Column(  # type: ignore[assignment]
        String, nullable=False, default="new"
    )  # new/acknowledged/investigating/resolved/false_positive
    assigned_analyst: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    mitre_technique: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]  # e.g. "T1059"

    chain_hash: Mapped[str | None] = Column(  # type: ignore[assignment]
        String, nullable=True
    )  # delegation chain hash for context
    title: Mapped[str] = Column(String, nullable=False, default="Security Alert")  # type: ignore[assignment]
    description: Mapped[str | None] = Column(Text, nullable=True)  # type: ignore[assignment]
    details: Mapped[Any] = Column(JSONB, default=dict)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]
    updated_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now, onupdate=_now
    )


class RuleToMitreTechnique(Base):
    """Static mapping: violation/rule types → MITRE ATT&CK technique IDs."""

    __tablename__ = "rule_to_mitre_technique"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    rule_type: Mapped[str] = Column(String, nullable=False, unique=True)  # type: ignore[assignment]  # e.g. "prompt_injection"

    mitre_technique_id: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]  # e.g. "T1059"

    mitre_technique_name: Mapped[str | None] = Column(  # type: ignore[assignment]
        String, nullable=True
    )  # e.g. "Command and Scripting Interpreter"
    mitre_tactic: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]  # e.g. "Execution"


# ---------------------------------------------------------------------------
# Security Expansion: IDS/IPS
# ---------------------------------------------------------------------------


class AgentViolationCounterRow(Base):
    """Persistent sliding-window counters for agent violations (IPS auto-containment)."""

    __tablename__ = "agent_violation_counters"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    agent_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("agents.id", ondelete="CASCADE"), nullable=False
    )
    window_start: Mapped[datetime] = Column(DateTime(timezone=True), nullable=False)  # type: ignore[assignment]
    violation_count: Mapped[int | None] = Column(Integer, default=0)  # type: ignore[assignment]
    critical_count: Mapped[int | None] = Column(Integer, default=0)  # type: ignore[assignment]
    updated_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Security Expansion: Compliance
# ---------------------------------------------------------------------------


class ComplianceRulePack(Base):
    """Records which compliance frameworks are installed per workspace."""

    __tablename__ = "compliance_rule_packs"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    framework: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]  # e.g. "RBI", "PCI-DSS"

    version: Mapped[str | None] = Column(String, default="1.0")  # type: ignore[assignment]
    rules_count: Mapped[int | None] = Column(Integer, default=0)  # type: ignore[assignment]
    is_active: Mapped[bool | None] = Column(Boolean, default=True)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Spend & Budget Governance
# ---------------------------------------------------------------------------


class WorkspaceSpendLimit(Base):
    """Organization/Workspace level monthly financial and token spend budgets."""

    __tablename__ = "workspace_spend_limits"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    monthly_budget_usd: Mapped[float] = Column(Float, default=1000.0, nullable=False)  # type: ignore[assignment]
    token_budget: Mapped[int] = Column(BigInteger, default=10000000, nullable=False)  # type: ignore[assignment]
    current_spend_usd: Mapped[float] = Column(Float, default=0.0, nullable=False)  # type: ignore[assignment]
    current_tokens: Mapped[int] = Column(BigInteger, default=0, nullable=False)  # type: ignore[assignment]
    hard_limit_action: Mapped[str] = Column(String, default="block", nullable=False)  # type: ignore[assignment]  # block | warn

    alert_threshold_pct: Mapped[float] = Column(Float, default=80.0, nullable=False)  # type: ignore[assignment]
    reset_day_of_month: Mapped[int] = Column(Integer, default=1, nullable=False)  # type: ignore[assignment]
    last_reset_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now
    )
    created_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]
    updated_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now, onupdate=_now
    )


class AgentSpendLimit(Base):
    """Per-agent or user financial and token spend limit."""

    __tablename__ = "agent_spend_limits"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    agent_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("agents.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    monthly_budget_usd: Mapped[float] = Column(Float, default=100.0, nullable=False)  # type: ignore[assignment]
    token_budget: Mapped[int] = Column(BigInteger, default=1000000, nullable=False)  # type: ignore[assignment]
    current_spend_usd: Mapped[float] = Column(Float, default=0.0, nullable=False)  # type: ignore[assignment]
    current_tokens: Mapped[int] = Column(BigInteger, default=0, nullable=False)  # type: ignore[assignment]
    is_active: Mapped[bool] = Column(Boolean, default=True, nullable=False)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]
    updated_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now, onupdate=_now
    )


class SpendLedger(Base):
    """Immutable ledger recording cost and token consumption per task or inspection."""

    __tablename__ = "spend_ledger"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    agent_id: Mapped[uuid.UUID | None] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("agents.id", ondelete="SET NULL"), nullable=True
    )
    task_id: Mapped[uuid.UUID | None] = Column(UUID(as_uuid=True), nullable=True)  # type: ignore[assignment]
    tokens_used: Mapped[int] = Column(Integer, default=0, nullable=False)  # type: ignore[assignment]
    cost_usd: Mapped[float] = Column(Float, default=0.0, nullable=False)  # type: ignore[assignment]
    model_name: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    operation: Mapped[str] = Column(String, default="inspect", nullable=False)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# RBAC & Organization Member Management
# ---------------------------------------------------------------------------


class WorkspaceMember(Base):
    """Workspace users and operators with assigned roles and fine-grained permissions."""

    __tablename__ = "workspace_members"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    email: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    name: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    role: Mapped[str] = Column(  # type: ignore[assignment]
        String, default="developer", nullable=False
    )  # admin | security_admin | soc_analyst | auditor | developer | viewer | custom
    permissions: Mapped[Any] = Column(  # type: ignore[assignment]
        JSONB, default=list, nullable=False
    )  # explicit permission grant overrides
    is_active: Mapped[bool] = Column(Boolean, default=True, nullable=False)  # type: ignore[assignment]
    scim_external_id: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    # A pending invite. Accepting it links the person's account to the workspace.
    invite_token_hash: Mapped[str | None] = Column(  # type: ignore[assignment]
        String, nullable=True, unique=True, index=True
    )
    invite_expires_at: Mapped[datetime | None] = Column(DateTime(timezone=True), nullable=True)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]
    updated_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now, onupdate=_now
    )


class CustomRole(Base):
    """Custom fine-grained role definition with tailored permission matrix."""

    __tablename__ = "custom_roles"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    description: Mapped[str | None] = Column(Text, nullable=True)  # type: ignore[assignment]
    permissions: Mapped[Any] = Column(JSONB, default=list, nullable=False)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Enterprise Audit Trail
# ---------------------------------------------------------------------------


class AuditLog(Base):
    """Immutable audit trail for all workspace, security, governance, and policy actions."""

    __tablename__ = "audit_logs"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    actor_id: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    actor_email: Mapped[str] = Column(String, nullable=False, default="system")  # type: ignore[assignment]
    actor_type: Mapped[str] = Column(  # type: ignore[assignment]
        String, default="user", nullable=False
    )  # user | agent | scim | system
    action: Mapped[str] = Column(  # type: ignore[assignment]
        String, nullable=False
    )  # e.g. "policy.create", "spend.update", "member.invite"
    entity_type: Mapped[str] = Column(  # type: ignore[assignment]
        String, nullable=False
    )  # policy | spend_limit | member | agent | ip_allowlist | network_rule | retention | scim
    entity_id: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    description: Mapped[str | None] = Column(Text, nullable=True)  # type: ignore[assignment]
    diff: Mapped[Any] = Column(  # type: ignore[assignment]
        JSONB, default=dict, nullable=False
    )  # {"before": {...}, "after": {...}}
    ip_address: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    user_agent: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    status: Mapped[str] = Column(String, default="success", nullable=False)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# Custom Data Retention & Privacy Controls
# ---------------------------------------------------------------------------


class DataRetentionPolicy(Base):
    """Data lifecycle retention periods and automatic scrubbing configurations."""

    __tablename__ = "data_retention_policies"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
    )
    task_payload_days: Mapped[int] = Column(Integer, default=30, nullable=False)  # type: ignore[assignment]
    telemetry_days: Mapped[int] = Column(Integer, default=90, nullable=False)  # type: ignore[assignment]
    violations_days: Mapped[int] = Column(Integer, default=180, nullable=False)  # type: ignore[assignment]
    soc_alerts_days: Mapped[int] = Column(Integer, default=180, nullable=False)  # type: ignore[assignment]
    audit_log_days: Mapped[int] = Column(Integer, default=365, nullable=False)  # type: ignore[assignment]  # compliance minimum

    auto_purge_enabled: Mapped[bool] = Column(Boolean, default=False, nullable=False)  # type: ignore[assignment]
    scrub_pii_after_days: Mapped[int] = Column(Integer, default=14, nullable=False)  # type: ignore[assignment]
    last_purged_at: Mapped[datetime | None] = Column(DateTime(timezone=True), nullable=True)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]
    updated_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now, onupdate=_now
    )


# ---------------------------------------------------------------------------
# Network-Level Access Control & IP Allowlisting
# ---------------------------------------------------------------------------


class NetworkAccessRule(Base):
    """CIDR and protocol-level network boundaries for agent mesh communication."""

    __tablename__ = "network_access_rules"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    priority: Mapped[int] = Column(Integer, nullable=False, default=100)  # type: ignore[assignment]
    name: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    description: Mapped[str | None] = Column(Text, nullable=True)  # type: ignore[assignment]
    source_cidr: Mapped[str] = Column(String, nullable=False, default="0.0.0.0/0")  # type: ignore[assignment]
    destination_agent_id: Mapped[uuid.UUID | None] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("agents.id", ondelete="CASCADE"), nullable=True
    )
    action: Mapped[str] = Column(String, nullable=False, default="allow")  # type: ignore[assignment]  # allow | deny

    protocol: Mapped[str] = Column(  # type: ignore[assignment]
        String, default="all", nullable=False
    )  # all | http | grpc | websocket
    port_range: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    is_active: Mapped[bool] = Column(Boolean, default=True, nullable=False)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]


class IpAllowlistEntry(Base):
    """IP / CIDR allowlisting for dashboard and API access."""

    __tablename__ = "ip_allowlist_entries"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    cidr_or_ip: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    label: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    scope: Mapped[str] = Column(String, default="all", nullable=False)  # type: ignore[assignment]  # all | dashboard | api

    is_enabled: Mapped[bool] = Column(Boolean, default=True, nullable=False)  # type: ignore[assignment]
    expires_at: Mapped[datetime | None] = Column(DateTime(timezone=True), nullable=True)  # type: ignore[assignment]
    created_by: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# SCIM 2.0 Integration
# ---------------------------------------------------------------------------


class SCIMToken(Base):
    """Authentication tokens for SCIM 2.0 IdP provisioning."""

    __tablename__ = "scim_tokens"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    token_hash: Mapped[str] = Column(String, nullable=False, unique=True)  # type: ignore[assignment]
    name: Mapped[str] = Column(String, default="Default SCIM Token", nullable=False)  # type: ignore[assignment]
    expires_at: Mapped[datetime | None] = Column(DateTime(timezone=True), nullable=True)  # type: ignore[assignment]
    last_used_at: Mapped[datetime | None] = Column(DateTime(timezone=True), nullable=True)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(DateTime(timezone=True), default=_now)  # type: ignore[assignment]


# ---------------------------------------------------------------------------
# DLP policies
# ---------------------------------------------------------------------------


class DlpPolicy(Base):
    """Tenant DLP rule binding a data class + destination to an action."""

    __tablename__ = "dlp_policies"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    data_class: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]  # financial | identity | health | contact | sensitive
    destination: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]  # e.g. internal | external | vendor | partner
    action: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]  # allow | redact | tokenize | hash | block
    allowed_purposes: Mapped[Any] = Column(JSONB, default=list, nullable=True)  # type: ignore[assignment]
    enabled: Mapped[bool] = Column(Boolean, default=True, nullable=False)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now
    )
    updated_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now, onupdate=_now
    )


class DlpToken(Base):
    """An encrypted value that a token stands for."""

    __tablename__ = "dlp_tokens"
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), primary_key=True
    )
    token: Mapped[str] = Column(String, primary_key=True)  # type: ignore[assignment]
    key_id: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    nonce: Mapped[bytes] = Column(LargeBinary, nullable=False)  # type: ignore[assignment]
    ciphertext: Mapped[bytes] = Column(LargeBinary, nullable=False)  # type: ignore[assignment]
    expires_at: Mapped[datetime] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), nullable=False, index=True
    )


# ---------------------------------------------------------------------------
# Self-serve SaaS Accounts, API Keys & BYOK LLM Configuration
# ---------------------------------------------------------------------------


class Account(Base):
    """User account representing an individual prosumer or organization member."""

    __tablename__ = "accounts"

    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    email: Mapped[str] = Column(String, unique=True, index=True, nullable=False)  # type: ignore[assignment]
    password_hash: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]  # Nullable for OAuth users
    provider: Mapped[str] = Column(String, default="email", nullable=False)  # type: ignore[assignment]  # email | github | google
    provider_user_id: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    full_name: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    avatar_url: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    tier: Mapped[str] = Column(String, default="free", nullable=False)  # type: ignore[assignment]  # free | pro | team | enterprise
    created_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now
    )
    updated_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now, onupdate=_now
    )


class AccountWorkspace(Base):
    """Membership link between an Account and a Workspace."""

    __tablename__ = "account_workspaces"

    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    account_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True),
        ForeignKey("accounts.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    role: Mapped[str] = Column(String, default="owner", nullable=False)  # type: ignore[assignment]  # owner | member (role in workspace_members)
    created_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now
    )


class APIKeyRecord(Base):
    """Workspace API key metadata and hash for fine-grained multi-key management."""

    __tablename__ = "api_key_records"

    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    name: Mapped[str] = Column(String, default="Default Key", nullable=False)  # type: ignore[assignment]
    key_prefix: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]  # e.g. "a2a_sk_abc..."
    key_hash: Mapped[str] = Column(String, unique=True, index=True, nullable=False)  # type: ignore[assignment]
    created_by_account_id: Mapped[uuid.UUID | None] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True),
        ForeignKey("accounts.id", ondelete="SET NULL"),
        nullable=True,
    )
    last_used_at: Mapped[datetime | None] = Column(DateTime(timezone=True), nullable=True)  # type: ignore[assignment]
    expires_at: Mapped[datetime | None] = Column(DateTime(timezone=True), nullable=True)  # type: ignore[assignment]
    is_revoked: Mapped[bool] = Column(Boolean, default=False, nullable=False)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now
    )


class WorkspaceLLMConfig(Base):
    """Per-workspace LLM provider configuration for Bring-Your-Own-Key (BYOK)."""

    __tablename__ = "workspace_llm_configs"

    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        unique=True,
        nullable=False,
        index=True,
    )
    provider: Mapped[str] = Column(String, default="groq", nullable=False)  # type: ignore[assignment]  # groq | openai | anthropic | local | ollama
    model: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]  # e.g. "llama-guard-3-8b", "gpt-4o-mini"
    base_url: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    api_key_encrypted: Mapped[str | None] = Column(Text, nullable=True)  # type: ignore[assignment]
    llm_enabled: Mapped[bool] = Column(Boolean, default=True, nullable=False)  # type: ignore[assignment]
    timeout_seconds: Mapped[float] = Column(Float, default=5.0, nullable=False)  # type: ignore[assignment]
    cache_enabled: Mapped[bool] = Column(Boolean, default=True, nullable=False)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now
    )
    updated_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now, onupdate=_now
    )


# ---------------------------------------------------------------------------
# SaaS Billing & Subscription
# ---------------------------------------------------------------------------


class BillingSubscription(Base):
    """SaaS billing subscription via Razorpay."""

    __tablename__ = "billing_subscriptions"

    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    account_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True),
        ForeignKey("accounts.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    razorpay_customer_id: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    razorpay_subscription_id: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]
    plan_id: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]  # e.g., "plan_ProTier"
    tier: Mapped[str | None] = Column(String, default="pro", nullable=True)  # type: ignore[assignment]  # free | pro | team
    status: Mapped[str] = Column(String, default="active", nullable=False)  # type: ignore[assignment]  # active | past_due | canceled
    current_period_start: Mapped[datetime | None] = Column(DateTime(timezone=True), nullable=True)  # type: ignore[assignment]
    current_period_end: Mapped[datetime | None] = Column(DateTime(timezone=True), nullable=True)  # type: ignore[assignment]
    cancel_at_period_end: Mapped[bool] = Column(Boolean, default=False, nullable=False)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now
    )
    updated_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now, onupdate=_now
    )


class UsageMeter(Base):
    """Monthly inspection usage counter per workspace for quota enforcement."""

    __tablename__ = "usage_meters"
    __table_args__ = (
        UniqueConstraint("workspace_id", "period", name="uq_usage_meters_workspace_period"),
    )

    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True),
        ForeignKey("workspaces.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    period: Mapped[str] = Column(String, nullable=False, index=True)  # type: ignore[assignment]  # "2026-10" format
    inspections_count: Mapped[int] = Column(Integer, default=0, nullable=False)  # type: ignore[assignment]
    llm_inspections_count: Mapped[int] = Column(Integer, default=0, nullable=False)  # type: ignore[assignment]
    api_calls_count: Mapped[int] = Column(Integer, default=0, nullable=False)  # type: ignore[assignment]
    bandwidth_bytes: Mapped[int] = Column(BigInteger, default=0, nullable=False)  # type: ignore[assignment]

    # Tier limits (denormalized for fast enforcement)
    inspections_limit: Mapped[int] = Column(Integer, default=10000, nullable=False)  # type: ignore[assignment]
    llm_inspections_limit: Mapped[int | None] = Column(Integer, nullable=True)  # type: ignore[assignment]

    created_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now
    )
    updated_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now, onupdate=_now
    )


# ---------------------------------------------------------------------------
# STIX/TAXII Threat Intelligence
# ---------------------------------------------------------------------------


class ThreatIntelCollection(Base):
    """TAXII 2.1 collection storing STIX objects per workspace."""

    __tablename__ = "threat_intel_collections"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    collection_alias: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]  # e.g. "violations", "threat-intel"
    title: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    description: Mapped[str | None] = Column(Text, nullable=True)  # type: ignore[assignment]
    can_read: Mapped[bool] = Column(Boolean, default=True, nullable=False)  # type: ignore[assignment]
    can_write: Mapped[bool] = Column(Boolean, default=False, nullable=False)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now
    )


class STIXObject(Base):
    """Persisted STIX 2.1 object within a TAXII collection."""

    __tablename__ = "stix_objects"
    __table_args__ = (Index("ix_stix_objects_workspace_source", "workspace_id", "source"),)
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    collection_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True),
        ForeignKey("threat_intel_collections.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    stix_id: Mapped[str] = Column(String, nullable=False, index=True)  # type: ignore[assignment]  # e.g. "indicator--uuid"
    stix_type: Mapped[str] = Column(String, nullable=False, index=True)  # type: ignore[assignment]  # e.g. "indicator"
    spec_version: Mapped[str] = Column(String, default="2.1", nullable=False)  # type: ignore[assignment]
    stix_data: Mapped[Any] = Column(JSONB, nullable=False)  # type: ignore[assignment]  # Full STIX JSON object
    source: Mapped[str] = Column(String, default="internal", nullable=False)  # type: ignore[assignment]  # firewall-inspection | taxii-api | feed:<id>
    created_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now, index=True
    )


class ThreatFeed(Base):
    """Configuration for an external TAXII 2.1 feed to consume threat intelligence from."""

    __tablename__ = "threat_feeds"
    id: Mapped[uuid.UUID] = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)  # type: ignore[assignment]
    workspace_id: Mapped[uuid.UUID] = Column(  # type: ignore[assignment]
        UUID(as_uuid=True), ForeignKey("workspaces.id", ondelete="CASCADE"), nullable=False
    )
    name: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    taxii_url: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]  # Discovery URL
    api_root: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]
    collection_id: Mapped[str] = Column(String, nullable=False)  # type: ignore[assignment]  # Remote collection UUID
    auth_type: Mapped[str] = Column(String, default="none", nullable=False)  # type: ignore[assignment]  # none | basic | bearer
    auth_credentials: Mapped[str | None] = Column(Text, nullable=True)  # type: ignore[assignment]  # Encrypted credentials
    poll_interval_minutes: Mapped[int] = Column(Integer, default=60, nullable=False)  # type: ignore[assignment]
    enabled: Mapped[bool] = Column(Boolean, default=True, nullable=False)  # type: ignore[assignment]
    last_polled_at: Mapped[datetime | None] = Column(DateTime(timezone=True), nullable=True)  # type: ignore[assignment]
    last_poll_status: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]  # success | empty | partial | error: ...
    added_after: Mapped[str | None] = Column(String, nullable=True)  # type: ignore[assignment]  # where to go on, in the feed's own time
    objects_received: Mapped[int | None] = Column(Integer, default=0)  # type: ignore[assignment]
    created_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now
    )
    updated_at: Mapped[datetime | None] = Column(  # type: ignore[assignment]
        DateTime(timezone=True), default=_now, onupdate=_now
    )
