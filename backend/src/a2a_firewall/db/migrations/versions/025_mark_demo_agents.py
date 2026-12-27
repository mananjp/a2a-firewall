"""Mark the agents that demos created, so that demos keep using them.

A demo used to act as the workspace's first agents, whoever those were. Now demos and
the simulation only use agents that carry this mark.

Revision ID: 025_mark_demo_agents
Revises: 024_cleanup_indexes
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "025_mark_demo_agents"
down_revision = "024_cleanup_indexes"
branch_labels = None
depends_on = None

# As the demos and the simulation have created them so far
_DEMO_AGENTS = (
    ("Planner Agent", "Orchestrates tasks across the mesh"),
    ("Research Agent", "Retrieves and summarises information"),
    ("Compliance Agent", "Validates regulatory constraints"),
    ("Orchestrator Agent", "Root orchestrator that delegates tasks across the mesh"),
    ("Research Agent", "Retrieves and summarises information, verifies identity"),
    ("Payments Agent", "Processes payments, holds, and wire transfers"),
    ("Customer Service", "First point of contact for customer queries"),
    ("Fraud Investigation", "Investigates suspicious activity and fraud alerts"),
    ("KYC Agent", "Know Your Customer identity verification"),
)


def upgrade() -> None:
    for name, description in _DEMO_AGENTS:
        op.execute(
            sa.text(
                "UPDATE agents SET metadata = coalesce(metadata, '{}') || '{\"demo\": true}' "
                "WHERE name = :name AND description = :description"
            ).bindparams(name=name, description=description)
        )


def downgrade() -> None:
    op.execute("UPDATE agents SET metadata = metadata - 'demo' WHERE metadata ? 'demo'")
