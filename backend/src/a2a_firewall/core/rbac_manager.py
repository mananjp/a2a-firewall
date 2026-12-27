"""Role-Based Access Control (RBAC) with Fine-Grained Permissioning.

Defines standard role matrices, fine-grained capability tokens, and authorization checkers.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

# Complete registry of fine-grained permissions
ALL_PERMISSIONS: dict[str, str] = {
    # Spend & Budget Governance
    "spend:read": "View workspace and agent budget allocations, spend usage, and ledgers",
    "spend:manage": "Configure and update workspace and agent monthly budgets and hard limit actions",
    # Policies & Guardrails
    "policies:read": "View firewall rules and policy definitions",
    "policies:write": "Create, edit, reorder, and delete firewall policy rules",
    # Agents & Schemas
    "agents:read": "View registered agents, identity keys, and capabilities",
    "agents:write": "Register, update, suspend, and reactivate agents and schemas",
    # Enterprise Audit Logs
    "audit:read": "View enterprise audit logs and delegation chains",
    "audit:export": "Export CSV/JSON audit packages and cryptographic evidence",
    # Compliance & Observability
    "compliance:read": "View compliance posture scores, framework rules, and gap reports",
    "compliance:manage": "Install or remove compliance packs",
    # Data Retention & Privacy
    "retention:read": "View data retention periods and storage consumption stats",
    "retention:manage": "Configure data aging periods, PII auto-scrubbing, and run manual purges",
    # Network Security & IP Allowlisting
    "network:read": "View network access rules and IP allowlist entries",
    "network:manage": "Configure network CIDR rules, IP allowlists, and traffic boundaries",
    # SCIM & Identity
    "scim:manage": "Manage SCIM 2.0 provisioning tokens, which can assign any role",
    # API keys & model provider
    "keys:manage": "Create API keys with full workspace access and configure the LLM provider",
    # Human review
    "review:read": "View messages held for human review, including their content",
    "review:decide": "Approve or reject messages held for human review",
    # Telemetry
    "telemetry:read": "View live inspection telemetry",
    # SOC & Triage
    "soc:read": "View SOC security alerts, MITRE mappings, and live threat feed",
    "soc:write": "Acknowledge, investigate, assign, and resolve SOC security alerts",
    # Team & RBAC Management
    "members:read": "View workspace team members and role assignments",
    "members:manage": "Invite, update roles, edit permissions, and remove workspace members",
    # DLP & Tokenization Vault
    "dlp:manage": "Manage DLP policies, inspect and tokenize data",
    "dlp:detokenize": "Detokenize vault tokens back to plaintext (audited, rate-limited)",
}

# Standard built-in role permission matrices
STANDARD_ROLES: dict[str, dict[str, Any]] = {
    "admin": {
        "name": "Administrator",
        "description": "Full access to all firewall settings, security policies, budgets, members, and audit logs.",
        "permissions": ["*"],
    },
    "security_admin": {
        "name": "Security Administrator",
        "description": "Manage security policies, network rules, IP allowlists, data retention, compliance, and IPS.",
        "permissions": [
            "policies:read",
            "policies:write",
            "network:read",
            "network:manage",
            "retention:read",
            "retention:manage",
            "compliance:read",
            "compliance:manage",
            "spend:read",
            "audit:read",
            "audit:export",
            "agents:read",
            "agents:write",
            "soc:read",
            "soc:write",
            "review:read",
            "review:decide",
            "telemetry:read",
            "members:read",
            "dlp:manage",
            "dlp:detokenize",
        ],
    },
    "soc_analyst": {
        "name": "SOC Analyst",
        "description": "Investigate security violations, triage alerts, inspect traces, and review quarantined tasks.",
        "permissions": [
            "soc:read",
            "soc:write",
            "audit:read",
            "compliance:read",
            "agents:read",
            "policies:read",
            "telemetry:read",
            "review:read",
            "review:decide",
            "network:read",
            "spend:read",
        ],
    },
    "auditor": {
        "name": "Compliance & Security Auditor",
        "description": "Read-only access to all audit logs, delegation chains, compliance posture, and export features.",
        "permissions": [
            "audit:read",
            "audit:export",
            "compliance:read",
            "review:read",
            "telemetry:read",
            "spend:read",
            "policies:read",
            "network:read",
            "retention:read",
            "agents:read",
            "soc:read",
            "members:read",
        ],
    },
    "developer": {
        "name": "Developer / Integration Engineer",
        "description": "Register and manage agents, test task schemas, run simulations, and view debugging telemetry.",
        "permissions": [
            "agents:read",
            "agents:write",
            "policies:read",
            "spend:read",
            "soc:read",
            "telemetry:read",
            "audit:read",
        ],
    },
    "viewer": {
        "name": "Read-Only Viewer",
        "description": "General overview and dashboard read-only visibility.",
        "permissions": [
            "spend:read",
            "policies:read",
            "agents:read",
            "compliance:read",
            "network:read",
            "retention:read",
            "soc:read",
            "telemetry:read",
            "audit:read",
            "members:read",
        ],
    },
}


def grants(permissions: Iterable[str], required: str) -> bool:
    """Whether a set of permissions covers the required one, including wildcards."""
    held = set(permissions)
    return bool(held & {"*", required, f"{required.split(':')[0]}:*"})


def expand(permissions: Iterable[str]) -> set[str]:
    """Replace wildcards with the permissions they stand for."""
    held = set(permissions)
    return {p for p in ALL_PERMISSIONS if grants(held, p)}


def is_known_permission(permission: str) -> bool:
    return permission == "*" or bool(expand([permission]))


def has_permission(
    role: str,
    custom_permissions: list[str] | None,
    required_permission: str,
) -> bool:
    """Evaluate whether a role + custom permission overrides grant the requested permission."""
    role_perms = STANDARD_ROLES.get(role, {}).get("permissions", [])
    return grants([*role_perms, *(custom_permissions or [])], required_permission)
