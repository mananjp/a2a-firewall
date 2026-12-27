from __future__ import annotations

from datetime import UTC, datetime

import pytest

from a2a_firewall.core.spend_manager import budget_month_start


@pytest.mark.parametrize(
    ("now", "reset_day", "start"),
    [
        ((2026, 5, 17, 9), 1, (2026, 5, 1)),
        ((2026, 5, 1, 0), 1, (2026, 5, 1)),
        ((2026, 5, 14, 23), 15, (2026, 4, 15)),
        ((2026, 5, 15, 0), 15, (2026, 5, 15)),
        ((2026, 1, 3, 12), 28, (2025, 12, 28)),
        ((2026, 3, 27, 12), 28, (2026, 2, 28)),
    ],
)
def test_budget_month_start(now: tuple, reset_day: int, start: tuple) -> None:
    assert budget_month_start(datetime(*now, tzinfo=UTC), reset_day) == datetime(*start, tzinfo=UTC)
