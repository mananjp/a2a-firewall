"""One usage counter per workspace and month, and room for large numbers.

Revision ID: 029_usage_counters
Revises: 028_dlp_tokens
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "029_usage_counters"
down_revision = "028_dlp_tokens"
branch_labels = None
depends_on = None

_LARGE = [
    ("usage_meters", "bandwidth_bytes"),
    ("workspace_spend_limits", "token_budget"),
    ("workspace_spend_limits", "current_tokens"),
    ("agent_spend_limits", "token_budget"),
    ("agent_spend_limits", "current_tokens"),
]


def upgrade() -> None:
    for table, column in _LARGE:
        op.alter_column(table, column, type_=sa.BigInteger, existing_type=sa.Integer)
    # Two first messages at the same moment made two counters: add them up in one
    op.execute(
        """
        WITH total AS (
            SELECT workspace_id, period, (array_agg(id ORDER BY created_at, id))[1] AS kept,
                   sum(inspections_count) AS inspections, sum(llm_inspections_count) AS llm,
                   sum(api_calls_count) AS calls, sum(bandwidth_bytes) AS bytes
            FROM usage_meters GROUP BY workspace_id, period HAVING count(*) > 1
        ), added_up AS (
            UPDATE usage_meters m
            SET inspections_count = t.inspections, llm_inspections_count = t.llm,
                api_calls_count = t.calls, bandwidth_bytes = t.bytes
            FROM total t WHERE m.id = t.kept
        )
        DELETE FROM usage_meters m USING total t
        WHERE m.workspace_id = t.workspace_id AND m.period = t.period AND m.id <> t.kept
        """
    )
    op.create_unique_constraint(
        "uq_usage_meters_workspace_period", "usage_meters", ["workspace_id", "period"]
    )


def downgrade() -> None:
    op.drop_constraint("uq_usage_meters_workspace_period", "usage_meters")
    for table, column in _LARGE:
        op.alter_column(
            table,
            column,
            type_=sa.Integer,
            existing_type=sa.BigInteger,
            postgresql_using=f"least({column}, 2147483647)",
        )
