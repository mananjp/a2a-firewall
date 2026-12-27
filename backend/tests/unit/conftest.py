from __future__ import annotations

from unittest.mock import AsyncMock

import pytest


@pytest.fixture(autouse=True)
def within_the_limits(monkeypatch: pytest.MonkeyPatch) -> None:
    """The database is imitated here and can't count. See integration/test_usage_limits.py."""
    monkeypatch.setattr(
        "a2a_firewall.detection.orchestrator.check_tier_quota",
        AsyncMock(return_value=(True, {"used": 0, "limit": 1})),
    )
    monkeypatch.setattr(
        "a2a_firewall.core.spend_manager.check_spend_limits",
        AsyncMock(return_value={"allowed": True}),
    )
