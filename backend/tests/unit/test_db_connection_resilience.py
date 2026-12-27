from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.pool import QueuePool

import a2a_firewall.main as main_mod
from a2a_firewall.core.config import settings
from a2a_firewall.db import database
from a2a_firewall.db.database import engine, ping_after_a_pause, statement_cache_args
from a2a_firewall.main import app


def test_engine_recycles_connections() -> None:
    assert engine.pool._recycle == settings.DATABASE_POOL_RECYCLE_SECONDS


@pytest.mark.parametrize(
    ("host", "setting", "cached"),
    [
        ("db", None, True),
        ("ep-cool-name-123.eu-central-1.aws.neon.tech", None, True),
        ("ep-cool-name-123-pooler.eu-central-1.aws.neon.tech", None, False),
        ("aws-0-ap-south-1.pooler.supabase.com", None, False),
        ("pgbouncer", False, False),
        ("ep-cool-name-123-pooler.eu-central-1.aws.neon.tech", True, True),
    ],
)
def test_statements_are_reused_except_behind_a_pooler(monkeypatch, host, setting, cached) -> None:
    monkeypatch.setattr(settings, "DATABASE_PREPARED_STATEMENTS", setting)
    args = statement_cache_args(f"postgresql+asyncpg://user:pooler@{host}:5432/db")
    off = {"statement_cache_size": 0, "prepared_statement_cache_size": 0}
    assert args == ({} if cached else off)


def test_a_connection_that_died_while_idle_is_replaced(monkeypatch) -> None:
    pooled = create_engine("sqlite://", poolclass=QueuePool, pool_size=1)
    ping_after_a_pause(SimpleNamespace(sync_engine=pooled))  # type: ignore[arg-type]
    pings: list[object] = []

    def closed(connection: object) -> bool:
        pings.append(connection)
        raise ConnectionResetError("closed by the server")

    monkeypatch.setattr(pooled.dialect, "do_ping", closed)

    def used_connection() -> object:
        with pooled.connect() as connection:
            assert connection.execute(text("SELECT 1")).scalar_one() == 1
            return connection.connection.driver_connection

    first = used_connection()
    assert used_connection() is first and not pings  # in use a moment ago: no ping

    monkeypatch.setattr(database, "PING_AFTER_SECONDS", 0)
    assert used_connection() is not first and len(pings) == 1
    pooled.dispose()


class _ClosedConnectionSession:
    """Simulates asyncpg raising InterfaceError('connection is closed')."""

    async def __aenter__(self) -> _ClosedConnectionSession:
        return self

    async def __aexit__(self, *args: object) -> None:
        return None

    async def execute(self, *args: object, **kwargs: object) -> None:
        from asyncpg.exceptions import InterfaceError

        raise InterfaceError("connection is closed")


def test_middleware_gracefully_handles_database_disconnect() -> None:
    """Verify middleware does not crash when DB connection is closed during Bearer token lookup."""
    original = main_mod.AsyncSessionLocal
    main_mod.AsyncSessionLocal = _ClosedConnectionSession  # type: ignore[attr-defined,assignment]
    try:
        with TestClient(app) as client:
            # Client sends Bearer token to public bootstrap endpoint
            resp = client.get(
                "/v1/demo/bootstrap",
                headers={"Authorization": "Bearer stale_token_123"},
            )
        # Should NOT fail with 500 InterfaceError
        assert resp.status_code == 200
        assert "scenarios" in resp.json()
    finally:
        main_mod.AsyncSessionLocal = original  # type: ignore[attr-defined]
