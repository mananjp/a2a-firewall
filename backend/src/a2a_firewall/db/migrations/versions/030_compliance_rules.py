"""Compliance packs that were installed earlier get the rules of today.

Revision ID: 030_compliance_rules
Revises: 029_usage_counters
"""

from __future__ import annotations

import json

import sqlalchemy as sa
from alembic import op

revision = "030_compliance_rules"
down_revision = "029_usage_counters"
branch_labels = None
depends_on = None

_CONTACT = ["email", "phone"]

# Pack, name of the rule until now, and what changed
_CHANGED = [
    (
        "DPDP",
        "DPDP: Flag Cross-Border PII Transfer",
        {
            "name": "DPDP: Flag Personal Data",
            "description": "Hold tasks containing a PAN, email address or phone number for review.",
            "block_reason": "DPDP compliance: personal data requires review",
            "check": ["indian_pan", *_CONTACT],
        },
    ),
    (
        "PCI-DSS",
        "PCI-DSS: Block Card Number with IBAN",
        {"name": "PCI-DSS: Block IBAN", "description": "Block tasks containing IBAN numbers."},
    ),
    ("GDPR", "GDPR: Flag Email/Phone PII Exposure", {"check": _CONTACT}),
    ("CCPA", "CCPA: Flag Email/Phone Exposure", {"check": _CONTACT}),
]


def upgrade() -> None:
    for framework, name, new in _CHANGED:
        op.get_bind().execute(
            sa.text(
                """
                UPDATE policy_rules
                SET name = coalesce(:name, name), description = coalesce(:description, description),
                    block_reason = coalesce(:block_reason, block_reason),
                    condition_expr = coalesce(CAST(:condition AS jsonb), condition_expr)
                WHERE framework_tag = :framework AND name = :old_name
                """
            ),
            {
                "framework": framework,
                "old_name": name,
                "name": new.get("name"),
                "description": new.get("description"),
                "block_reason": new.get("block_reason"),
                "condition": json.dumps({"_pii_check": new["check"]}) if "check" in new else None,
            },
        )


def downgrade() -> None:
    """The earlier version never applied these rules, whatever their condition is."""
