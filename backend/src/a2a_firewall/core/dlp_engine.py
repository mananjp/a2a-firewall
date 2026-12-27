"""Lineage-aware DLP engine.

Moves the product beyond "does this text contain PII?" to
**what should happen to classified data given where it is going and for what
purpose**, with lineage tracking so transformed data stays classified.

Policy model: for a given ``destination`` (what the data is being sent to /
used for) and a given ``data_class``, the engine decides an action:

- ``allow``      — data may flow in its original form.
- ``redact``     — strip PII spans, keep the rest.
- ``tokenize``   — replace PII spans with reversible tokens.
- ``hash``       — replace PII spans with a digest that cannot be reversed.
- ``block``      — refuse the data entirely.

A ``DlpPolicy`` rule binds a ``(data_class, destination)`` pair to an action and
optional ``allowed_purposes``. Of the rules for a pair that allow the declared
purpose, the strictest decides. If there are rules but none allows the purpose, the
data is blocked.

The engine is deliberately **pure** (no DB, no I/O); the persistence/routing
layer wraps it with the ``DlpPolicy`` table and REST endpoints, and stores the
tokens that ``vault`` made.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from a2a_firewall.core.dlp_lineage import DerivedDataTracker, stable_digest
from a2a_firewall.core.dlp_tokenizer import PIIOccurrence, redact_spans, replace_spans
from a2a_firewall.core.vault import TokenVault
from a2a_firewall.detection.pii_patterns import PIIMatch, scan_all_pii

# Default actions per data class when no explicit policy rule exists.
_DEFAULT_ACTIONS: dict[str, str] = {
    "financial": "redact",
    "identity": "redact",
    "health": "block",
    "contact": "allow",
    "sensitive": "redact",
}
# There are rules for the data and destination, but none allows the purpose
_WRONG_PURPOSE = "purpose_limitation"


@dataclass
class DlpRule:
    """A tenant DLP policy rule binding class + destination to an action."""

    data_class: str
    destination: str
    action: str  # allow | redact | tokenize | hash | block
    allowed_purposes: list[str] | None = None  # None = any purpose
    enabled: bool = True


@dataclass
class DlpDecision:
    """Outcome of an interference on a text payload."""

    action: str
    blocked: bool
    transformed_text: str | None = None
    findings: list[dict[str, Any]] = field(default_factory=list)
    derived: bool = False
    source_digest: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "blocked": self.blocked,
            "transformed_text": self.transformed_text,
            "derived": self.derived,
            "source_digest": self.source_digest,
            "findings": self.findings,
        }


class DLPEngine:
    """Evaluate a payload against DLP rules and produce a transformed output."""

    def __init__(
        self,
        rules: list[DlpRule],
        vault: TokenVault,
        tracker: DerivedDataTracker | None = None,
        tokenize_mode: bool = False,
    ) -> None:
        self.rules = rules
        self.vault = vault
        self.tracker = tracker or DerivedDataTracker()
        self.tokenize_mode = tokenize_mode

    # -- policy helpers -----------------------------------------------------
    def _action_for(self, data_class: str, destination: str, purpose: str | None) -> str:
        """What to do with this kind of data for this destination and purpose."""
        rules = [
            rule
            for rule in self.rules
            if rule.enabled and rule.data_class == data_class and rule.destination == destination
        ]
        allowed = [
            rule.action
            for rule in rules
            if not rule.allowed_purposes or purpose in rule.allowed_purposes
        ]
        if allowed:
            return _resolve_action(allowed)
        return _WRONG_PURPOSE if rules else _DEFAULT_ACTIONS.get(data_class, "redact")

    # -- main entrypoint ----------------------------------------------------
    def inspect(
        self,
        text: str,
        *,
        destination: str = "internal",
        purpose: str | None = None,
        know_pii: bool = True,
    ) -> DlpDecision:
        """Classify and transform ``text`` destined for ``destination``."""
        matches = scan_all_pii(text) if know_pii else []
        # Collapse overlapping matcher hits to the widest span; only the
        # representative (widest) match's data class drives the action so a
        # card that a phone/aadhaar detector also overlaps never inherits their
        # (weaker) default action.
        representatives = self._representative_matches(text, matches)

        # Decide the most restrictive action across all representative classes.
        actions_seen = [
            self._action_for(data_class, destination, purpose)
            for data_class in {m.data_class for m in representatives}
        ]
        if _WRONG_PURPOSE in actions_seen:
            return DlpDecision(
                action="block",
                blocked=True,
                findings=[
                    {
                        "violation_type": _WRONG_PURPOSE,
                        "severity": "high",
                        "description": f"Purpose '{purpose}' not allowed for destination '{destination}'.",
                        "pattern_type": _WRONG_PURPOSE,
                        "matched_text": "",
                        "confidence": 1.0,
                        "framework_tags": ["GDPR", "DPDP"],
                        "span": [0, 0],
                    }
                ],
            )

        # Derived-data check: if this content derives from known-sensitive
        # data, treat it as sensitive even if its raw token no longer matches.
        source_digest = self.tracker.classify(text) if self.tracker else None
        derived = source_digest is not None

        occurrences = [
            PIIOccurrence(value=text[m.start : m.end], start=m.start, end=m.end)
            for m in representatives
        ]
        final_action = _resolve_action(actions_seen)

        # If tokenize_mode was explicitly requested and the content isn't blocked, force tokenize
        if self.tokenize_mode and final_action != "block" and occurrences:
            final_action = "tokenize"

        if final_action == "block" or (derived and _is_block_when_derived(actions_seen)):
            return DlpDecision(
                action="block",
                blocked=True,
                derived=derived,
                source_digest=source_digest,
                findings=self._findings_for(matches, destination, derived, text),
            )

        transformed = text
        if final_action in ("redact", "hash", "tokenize") and occurrences:
            if final_action == "redact":
                transformed = redact_spans(text, occurrences)
            elif final_action == "hash":
                transformed = replace_spans(text, occurrences, lambda o: self.vault.hash(o.value))
            else:
                kinds = {m.start: m.data_class for m in representatives}
                transformed = replace_spans(
                    text, occurrences, lambda o: self.vault.tokenize(o.value, kinds[o.start])
                )

        # Register the matched raw values as known-sensitive sources so that
        # reformatted derivatives are still classified later.
        derived_from: list[str] = []
        if self.tracker:
            if source_digest:
                derived_from = [source_digest]
            else:
                derived_from = [stable_digest(text[m.start : m.end]) for m in representatives]
            for value in (text[m.start : m.end] for m in representatives):
                self.tracker.observe(value, derived_from)

        return DlpDecision(
            action=final_action,
            blocked=False,
            transformed_text=transformed,
            derived=derived,
            source_digest=source_digest,
            findings=self._findings_for(matches, destination, derived, text),
        )

    def _representative_matches(self, text: str, matches: list[PIIMatch]) -> list[PIIMatch]:
        """Return the widest non-overlapping matches (one per region).

        Sorting by start then widest-first and greedily skipping overlaps yields
        exactly one representative per contiguous signal region.
        """
        valid = [m for m in matches if m.start >= 0 and m.end > m.start]
        valid.sort(key=lambda m: (m.start, -(m.end - m.start)))
        kept: list[PIIMatch] = []
        for m in valid:
            if any(k.start < m.end and m.start < k.end for k in kept):
                continue
            kept.append(m)
        return kept

    def _findings_for(
        self, matches: list[PIIMatch], destination: str, derived: bool, text: str = ""
    ) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        if derived:
            findings.append(
                {
                    "pattern_type": "derived_data",
                    "matched_text": "[DERIVED]",
                    "confidence": 0.8,
                    "framework_tags": ["GDPR", "DPDP"],
                    "data_class": "sensitive",
                    "span": [0, len(text)] if text else [0, 0],
                    "violation_type": "sensitive_derived_data",
                    "severity": "medium",
                    "description": "Content derives from previously-classified sensitive data.",
                    "details": {},
                }
            )
        for m in matches:
            findings.append(
                {
                    "pattern_type": m.pattern_type,
                    "matched_text": m.matched_text,
                    "confidence": m.confidence,
                    "framework_tags": m.framework_tags,
                    "data_class": m.data_class,
                    "span": [m.start, m.end],
                    "violation_type": f"dlp_{m.data_class}_{m.pattern_type}",
                    "severity": "high" if m.confidence >= 0.85 else "medium",
                    "description": f"{m.pattern_type} ({m.data_class}) destined for '{destination}'.",
                    "details": {
                        "pattern_type": m.pattern_type,
                        "data_class": m.data_class,
                        "span": [m.start, m.end],
                    },
                }
            )
        return findings


def _resolve_action(actions: list[str]) -> str:
    """Merge several per-class actions into one, most restrictive first."""
    if "block" in actions:
        return "block"
    if "redact" in actions:
        return "redact"
    if "tokenize" in actions:
        return "tokenize"
    if "hash" in actions:
        return "hash"
    return "allow"


def _is_block_when_derived(actions: list[str]) -> bool:
    """Whether a derived (freshly-unmatched) payload should still block."""
    # Derived data that resolves to a block destination must never flow.
    return "block" in actions
