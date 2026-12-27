"""Threat indicators that a workspace brought in, and whether a message contains one.

They come from its TAXII feeds or were added through the API, are stored as STIX objects
of the workspace, and only ever apply to its own messages.

Checked are indicators that compare something with a text, or with any of several texts
(``=``, ``IN``, ``MATCHES``, ``OR``). Others are skipped: matching half of "this AND that"
would stop harmless messages.
"""

from __future__ import annotations

import asyncio
import logging
import re
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import regex
from sqlalchemy import ColumnElement, String, and_, cast, func, literal, or_, select, true
from sqlalchemy.ext.asyncio import AsyncSession

from a2a_firewall.db.models import STIXObject, ThreatFeed, TraceEvent
from a2a_firewall.detection.customer_patterns import MAX_SECONDS, compile_pattern

logger = logging.getLogger(__name__)

API_SOURCE = "taxii-api"

MAX_INDICATORS = 2000  # per workspace, the newest ones
MAX_PATTERN_CHARS = 4000
MIN_TEXT_CHARS = 4  # shorter ones occur in every other message
MAX_SCAN_SECONDS = 0.5  # for all indicators together, per message
_CHECK_EVERY_SECONDS = 60.0  # until then, changes made through another server process wait
_MAX_KEPT_CHARS = 10_000_000  # for all workspaces together

_TEXT = r"'(?:[^'\\]|\\.)*'"
_TEXTS = re.compile(_TEXT, re.S)
# Such as: file:hashes.'SHA-256' IN ('abc', 'def')
_COMPARISON = re.compile(
    rf"[\w-]+:(?:[\w.*\[\]-]|{_TEXT})+\s*(=|IN|MATCHES)\s*(\(?\s*{_TEXT}(?:\s*,\s*{_TEXT})*\s*\)?)",
    re.I | re.S,
)
_BETWEEN = re.compile(r"[\[\]()\s]+|OR\b", re.I)
_SEVERITIES = ("critical", "high", "medium", "low")


@dataclass(frozen=True)
class Indicator:
    """What to look for. One of the texts or patterns has to occur."""

    id: str
    category: str
    description: str
    severity: str
    mitre_technique: str
    pattern: str  # as the indicator has it
    texts: tuple[str, ...]  # lower case
    patterns: tuple[str, ...]
    valid_until: datetime | None

    def as_signature(self) -> dict[str, Any]:
        """The way the built-in signatures are listed."""
        return {
            "id": self.id,
            "category": self.category,
            "description": self.description,
            "severity": self.severity,
            "action": "block",
            "enabled": True,
            "pattern": self.pattern,
            "mitre_technique": self.mitre_technique,
        }


def _parse(pattern: str, pattern_type: str) -> tuple[list[str], list[str]]:
    """The texts and regular expressions of which one has to occur in a message."""
    if pattern_type == "pcre":
        between_slashes = re.fullmatch(r"/(.*)/\w*", pattern, re.S)
        return [], [between_slashes[1] if between_slashes else pattern]
    texts: list[str] = []
    patterns: list[str] = []
    position = 0
    while pattern_type == "stix" and position < len(pattern):
        part = _BETWEEN.match(pattern, position)
        if part is None:
            part = _COMPARISON.match(pattern, position)
            if part is None:
                return [], []
            values = [re.sub(r"\\([\\'])", r"\1", text[1:-1]) for text in _TEXTS.findall(part[2])]
            (patterns if part[1].upper() == "MATCHES" else texts).extend(values)
        position = part.end()
    return texts, patterns


def _is_usable(pattern: str) -> bool:
    """Whether a regular expression works, and does not occur in every message."""
    try:
        return not compile_pattern(pattern, regex.IGNORECASE).search("", timeout=MAX_SECONDS)
    except (ValueError, TimeoutError):
        return False


def _date(value: Any) -> datetime | None:
    try:
        date = datetime.fromisoformat(str(value))
    except ValueError:
        return None
    return date if date.tzinfo else date.replace(tzinfo=UTC)


def _words(stix: dict[str, Any], key: str) -> list[str]:
    values = stix.get(key)
    return [str(value).lower() for value in values] if isinstance(values, list) else []


def to_indicator(stix: dict[str, Any]) -> Indicator | None:
    """None if this cannot be checked against a message, or no longer applies."""
    pattern = stix.get("pattern")
    valid_until = _date(stix.get("valid_until"))
    if (
        stix.get("type") != "indicator"
        or stix.get("revoked") is True
        or (valid_until and valid_until < datetime.now(UTC))
        or not isinstance(pattern, str)
        or len(pattern) > MAX_PATTERN_CHARS
    ):
        return None
    texts, patterns = _parse(pattern, str(stix.get("pattern_type", "stix")))
    texts = [text.strip().lower() for text in texts if len(text.strip()) >= MIN_TEXT_CHARS]
    patterns = [p for p in patterns if _is_usable(p)]
    if not texts and not patterns:
        return None

    labels = _words(stix, "labels")
    rated = [str(stix.get("x_a2a_severity", "")).lower(), *labels]
    # "high" by itself makes the firewall hold a message, so a person decides about unrated ones
    severity = next((s for s in _SEVERITIES if s in rated), "high")
    category = "external_threat"
    if any("injection" in label for label in labels):
        category = "prompt_injection"
    elif any("exfil" in label for label in labels):
        category = "data_exfiltration"
    elif "malicious-activity" in _words(stix, "indicator_types"):
        category = "malicious_activity"
    phases = stix.get("kill_chain_phases")
    technique = next(
        (
            str(phase.get("phase_name", ""))
            for phase in (phases if isinstance(phases, list) else [])
            if isinstance(phase, dict) and phase.get("kill_chain_name") == "mitre-attack"
        ),
        "",
    )
    short_id = f"EXT-{str(stix.get('id', '')).split('--')[-1][:8].upper()}"
    return Indicator(
        id=short_id,
        category=category,
        description=str(stix.get("name") or f"External indicator {short_id}")[:300],
        severity=severity,
        mitre_technique=technique,
        pattern=pattern,
        texts=tuple(texts),
        patterns=tuple(patterns),
        valid_until=valid_until,
    )


def usable(objects: list[dict[str, Any]]) -> list[tuple[dict[str, Any], Indicator]]:
    """Those that can be checked, as they came and as they are checked."""
    pairs = ((stix, to_indicator(stix)) for stix in objects)
    return [(stix, indicator) for stix, indicator in pairs if indicator]


# ---------------------------------------------------------------------------
# The indicators of a workspace
# ---------------------------------------------------------------------------


@dataclass
class _Loaded:
    check_after: float
    version: tuple[Any, ...]
    indicators: list[Indicator]
    chars: int


_loaded: dict[uuid.UUID, _Loaded] = {}


def feed_source(feed_id: uuid.UUID) -> str:
    """What the objects of a feed are stored under."""
    return f"feed:{feed_id}"


def forget(workspace_id: uuid.UUID) -> None:
    """Look the indicators of a workspace up again, because they changed."""
    _loaded.pop(workspace_id, None)


def _brought_in(workspace_id: uuid.UUID) -> ColumnElement[bool]:
    """Added through the API, or by a feed that is switched on."""
    feeds = select(literal("feed:").concat(cast(ThreatFeed.id, String))).where(
        ThreatFeed.workspace_id == workspace_id, ThreatFeed.enabled
    )
    return and_(
        STIXObject.workspace_id == workspace_id,
        STIXObject.stix_type == "indicator",
        or_(STIXObject.source == API_SOURCE, STIXObject.source.in_(feeds)),
    )


async def stored_indicators(
    db: AsyncSession, workspace_id: uuid.UUID
) -> list[tuple[dict[str, Any], Indicator]]:
    """The indicators that are in use, see ``usable``."""
    rows = await db.execute(
        select(STIXObject.stix_id, STIXObject.stix_data)
        .where(_brought_in(workspace_id))
        .order_by(STIXObject.created_at.desc())
        .limit(MAX_INDICATORS)
    )
    newest: dict[str, dict[str, Any]] = {}
    for stix_id, stix in rows:
        newest.setdefault(stix_id, stix)
    return await asyncio.to_thread(usable, list(newest.values()))


async def workspace_indicators(db: AsyncSession, workspace_id: uuid.UUID) -> list[Indicator]:
    """What to look for in the messages of a workspace."""
    loaded = _loaded.get(workspace_id)
    if loaded and time.monotonic() < loaded.check_after:
        return loaded.indicators
    result = await db.execute(
        select(func.count(), func.max(STIXObject.created_at)).where(_brought_in(workspace_id))
    )
    version = tuple(result.one())
    if loaded is None or loaded.version != version:
        indicators = [indicator for _, indicator in await stored_indicators(db, workspace_id)]
        chars = 500 + sum(len(indicator.pattern) for indicator in indicators)
        if chars + sum(other.chars for other in _loaded.values()) > _MAX_KEPT_CHARS:
            _loaded.clear()
        loaded = _loaded[workspace_id] = _Loaded(0.0, version, indicators, chars)
    loaded.check_after = time.monotonic() + _CHECK_EVERY_SECONDS
    return loaded.indicators


async def signature_hits(db: AsyncSession, workspace_id: uuid.UUID) -> dict[str, int]:
    """In how many of this workspace's stored messages each signature was found."""
    found = func.jsonb_array_elements_text(TraceEvent.attributes["signature_ids"]).table_valued(
        "value"
    )
    rows = await db.execute(
        select(found.c.value, func.count())
        .select_from(TraceEvent)
        .join(found, true())
        .where(
            TraceEvent.workspace_id == workspace_id,
            TraceEvent.event_name == "firewall.ips_signatures",
        )
        .group_by(found.c.value)
    )
    return dict(rows.tuples().all())


# ---------------------------------------------------------------------------
# Looking for them
# ---------------------------------------------------------------------------


def _plain_text(payload: Any) -> str:
    """Everything a payload says, without the quoting and escaping of JSON."""
    parts: list[str] = []
    todo = [payload]
    while todo:
        node = todo.pop()
        if isinstance(node, dict):
            parts.extend(str(key) for key in node)
            todo.extend(node.values())
        elif isinstance(node, list):
            todo.extend(node)
        elif node is not None:
            parts.append(str(node))
    return "\n".join(parts)


def _occurs(value: str, text: str) -> bool:
    """Whether a value stands by itself in a text.

    "evil.com" is in "www.evil.com/a", but not in "notevil.com" or "evil.com.au".
    """
    if value not in text:
        return False
    before = r"(?<![\w-])" if re.match(r"\w", value) else ""
    after = r"(?![\w-]|\.\w)" if re.search(r"\w$", value) else ""
    return re.search(f"{before}{re.escape(value)}{after}", text) is not None


def scan_indicators(
    payload: Any, indicators: list[Indicator], ips_mode: str = "block"
) -> list[dict[str, Any]]:
    """The indicators that occur in a payload, in the form of ``SignatureEngine.scan``."""
    text = _plain_text(payload)
    lowered = text.lower()
    now = datetime.now(UTC)
    give_up_at = time.monotonic() + MAX_SCAN_SECONDS

    def matches(indicator: Indicator) -> bool:
        if indicator.valid_until and indicator.valid_until < now:
            return False
        try:
            if time.monotonic() > give_up_at:
                raise TimeoutError
            return any(_occurs(value, lowered) for value in indicator.texts) or any(
                compile_pattern(pattern, regex.IGNORECASE).search(text, timeout=MAX_SECONDS)
                for pattern in indicator.patterns
            )
        except TimeoutError:
            logger.warning("Checking for indicator %s took too long and was skipped", indicator.id)
            return False

    return [
        {
            "signature_id": indicator.id,
            "category": indicator.category,
            "pattern": indicator.pattern,
            "severity": indicator.severity,
            "action": "alert" if ips_mode == "monitor" else "block",
            "description": indicator.description,
            "mitre_technique": indicator.mitre_technique,
        }
        for indicator in indicators
        if matches(indicator)
    ]


async def find_indicators(
    db: AsyncSession, workspace_id: uuid.UUID, payload: Any, ips_mode: str
) -> list[dict[str, Any]]:
    """The indicators of a workspace that occur in one of its messages."""
    indicators = await workspace_indicators(db, workspace_id)
    if not indicators:
        return []
    # In a thread, so that a long check does not hold up everybody else
    return await asyncio.to_thread(scan_indicators, payload, indicators, ips_mode)
