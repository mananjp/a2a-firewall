"""The tier of accounts without a subscription depends on the installation."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from a2a_firewall.core.config import Settings, settings
from a2a_firewall.core.quota_manager import TIER_LIMITS, effective_tier


@pytest.mark.parametrize(
    ("subscribed", "default", "effective"),
    [
        (None, "free", "free"),
        ("free", "free", "free"),
        ("pro", "free", "pro"),
        ("free", "enterprise", "enterprise"),
        (None, "enterprise", "enterprise"),
        ("pro", "enterprise", "enterprise"),
        ("team", "pro", "team"),
        ("unknown", "free", "free"),
    ],
)
def test_the_higher_tier_counts(
    monkeypatch: pytest.MonkeyPatch, subscribed: str | None, default: str, effective: str
) -> None:
    monkeypatch.setattr(settings, "DEFAULT_TIER", default)
    limits = TIER_LIMITS.get(effective_tier(subscribed), TIER_LIMITS["free"])
    assert limits == TIER_LIMITS[effective]


def _example() -> dict[str, str]:
    lines = (Path(__file__).parents[2] / ".env.example").read_text(encoding="utf-8").splitlines()
    return dict(line.split("=", 1) for line in lines if line and not line.startswith("#"))


def test_the_example_settings_work_for_an_installation_of_your_own() -> None:
    example = _example()
    loaded = Settings(_env_file=None, **example)  # type: ignore[arg-type]
    assert loaded.DEFAULT_TIER == "enterprise"
    assert example["FRONTEND_URL"] == loaded.ALLOWED_ORIGINS  # the dashboard may call the API
    # Without real keys, there is no LLM and no payment to call
    assert not loaded.GROQ_API_KEY
    assert not loaded.RAZORPAY_KEY_ID


def test_a_misspelled_tier_is_refused() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, DEFAULT_TIER="enterprize")  # type: ignore[arg-type,call-arg]
