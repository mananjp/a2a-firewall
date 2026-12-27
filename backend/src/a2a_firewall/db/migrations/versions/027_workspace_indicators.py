"""Threat indicators belong to a workspace, and feeds are fetched regularly.

Revision ID: 027_workspace_indicators
Revises: 026_no_message_copies
"""

from __future__ import annotations

from collections.abc import Callable

import sqlalchemy as sa
from alembic import op

from a2a_firewall.core.byok_crypto import decrypt_api_key, encrypt_api_key

revision = "027_workspace_indicators"
down_revision = "026_no_message_copies"
branch_labels = None
depends_on = None


def _change_credentials(change: Callable[[str], str]) -> None:
    db = op.get_bind()
    feeds = db.execute(
        sa.text("SELECT id, auth_credentials FROM threat_feeds WHERE auth_credentials <> ''")
    ).all()
    for feed_id, credentials in feeds:
        db.execute(
            sa.text("UPDATE threat_feeds SET auth_credentials = :credentials WHERE id = :id"),
            {"id": feed_id, "credentials": change(credentials)},
        )


def upgrade() -> None:
    op.add_column("threat_feeds", sa.Column("added_after", sa.String, nullable=True))
    # So far, a fetch stored nothing, so the next one has to start from the beginning
    op.execute("UPDATE threat_feeds SET last_polled_at = NULL, last_poll_status = NULL")
    _change_credentials(encrypt_api_key)
    # Nothing was ever put into these
    op.execute(
        "DELETE FROM threat_intel_collections c "
        "WHERE collection_alias IN ('soc-alerts', 'ips-signatures') "
        "AND NOT EXISTS (SELECT 1 FROM stix_objects o WHERE o.collection_id = c.id)"
    )
    op.create_index("ix_stix_objects_workspace_source", "stix_objects", ["workspace_id", "source"])
    op.create_index(
        "ix_trace_events_signatures",
        "trace_events",
        ["workspace_id"],
        postgresql_where=sa.text("event_name = 'firewall.ips_signatures'"),
    )


def downgrade() -> None:
    op.drop_index("ix_trace_events_signatures", table_name="trace_events")
    op.drop_index("ix_stix_objects_workspace_source", table_name="stix_objects")
    _change_credentials(decrypt_api_key)
    op.drop_column("threat_feeds", "added_after")
