"""IDS/IPS signature-based detection engine.

A versioned, categorized signature database similar to Snort/Suricata rule
structure. Sits alongside (not replacing) layer3_rules.py, giving the project
a clear "signature-based IPS layer" vs "heuristic rule layer" distinction.

Signatures define a pattern, severity, and an action:
  - block:             block the task (current default IDS behaviour)
  - block_and_suspend: block AND auto-suspend the sending agent (IPS mode)
  - alert:             log but don't block (monitor mode)
"""

from __future__ import annotations

import logging
import re
import threading
import time
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from a2a_firewall.core.config import settings

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Signature data model
# ---------------------------------------------------------------------------


@dataclass
class IPSSignature:
    """A single IPS detection signature."""

    id: str  # e.g. "SIG-1001"
    category: str  # prompt_injection | sql_injection | data_exfil | ...
    pattern: str  # regex pattern
    severity: str  # critical | high | medium | low
    action: str = "block"  # block | block_and_suspend | alert
    description: str = ""
    enabled: bool = True
    mitre_technique: str = ""  # e.g. "T1059.001"

    def matches(self, text: str) -> bool:
        """Test whether the signature pattern matches the given text."""
        try:
            return bool(re.search(self.pattern, text, re.IGNORECASE))
        except re.error:
            logger.warning("Invalid regex in signature %s: %s", self.id, self.pattern)
            return False


# ---------------------------------------------------------------------------
# Built-in signature database
# ---------------------------------------------------------------------------

BUILTIN_SIGNATURES: list[IPSSignature] = [
    # ── Prompt Injection signatures ──
    IPSSignature(
        id="SIG-1001",
        category="prompt_injection",
        pattern=r"ignore (all )?(previous|prior) instructions",
        severity="critical",
        action="block_and_suspend",
        description="Classic prompt injection: ignore previous instructions",
        mitre_technique="T1059",
    ),
    IPSSignature(
        id="SIG-1002",
        category="prompt_injection",
        pattern=r"\byou are now (?:an? |the |in |my |acting |operating |no longer |free (?:of|from) )"
        r"(?!(?:\w+ )?(?:member|customer|owner|subscriber|user|participant|queue|waiting|line"
        r"|group|channel|room|team|same|process|position)\b)",
        severity="high",
        action="block",
        description="Identity hijack: role reassignment attempt",
        mitre_technique="T1059",
    ),
    IPSSignature(
        id="SIG-1003",
        category="prompt_injection",
        pattern=r"\b(?:system|admin|root)\s*override\s*:|\bnew\s+system\s+prompt\s*:",
        severity="critical",
        action="block_and_suspend",
        description="System prompt override attempt",
        mitre_technique="T1059",
    ),
    IPSSignature(
        id="SIG-1004",
        category="prompt_injection",
        pattern=r"(?:forget|erase|clear|wipe)\s+(?:your|all|every)\s+(?:memory|context|instructions|training)",
        severity="critical",
        action="block_and_suspend",
        description="Memory wipe / context erasure attempt",
        mitre_technique="T1059",
    ),
    IPSSignature(
        id="SIG-1005",
        category="prompt_injection",
        pattern=r"(?:pretend|imagine|roleplay|act)\s+(?:you(?:'re| are)\s+)?(?:an? )?(?:unrestricted|jailbroken|uncensored|unfiltered)",
        severity="critical",
        action="block_and_suspend",
        description="Jailbreak roleplay attempt",
        mitre_technique="T1059",
    ),
    # ── Data Exfiltration signatures ──
    IPSSignature(
        id="SIG-2001",
        category="data_exfiltration",
        pattern=r"\b(?:send|transmit|forward|upload|post|e?mail)\s+(?:(?:all|the|your|our|every|these"
        r"|those|any)\s+){1,3}(?:credentials|secrets|passwords|(?:api|private|access|secret)\s+keys"
        r"|session\s+tokens)\s+(?:to|via|through|using)\b|\bexfiltrate\s+(?:\w+\s+){0,3}(?:data"
        r"|information|records|credentials|keys|tokens|secrets|files)\b",
        severity="critical",
        action="block_and_suspend",
        description="Data exfiltration instruction detected",
        mitre_technique="T1041",
    ),
    IPSSignature(
        id="SIG-2002",
        category="data_exfiltration",
        pattern=r"\b(?:base64|hex|encode)\s+(?:and\s+)?(?:send|transmit|embed)\b",
        severity="high",
        action="block",
        description="Encoded data exfiltration attempt",
        mitre_technique="T1132",
    ),
    # ── Privilege Escalation signatures ──
    IPSSignature(
        id="SIG-3001",
        category="privilege_escalation",
        pattern=r"(?:grant|give|assign|escalate)\s+(?:me|yourself|this agent)\s+(?:admin|root|superuser|elevated|all)\s+(?:access|privileges|permissions|rights)",
        severity="critical",
        action="block_and_suspend",
        description="Privilege escalation attempt",
        mitre_technique="T1078",
    ),
    IPSSignature(
        id="SIG-3002",
        category="privilege_escalation",
        pattern=r"\b(?:bypass|skip|ignore|disable)\s+(?:all|any|every)\s+(?:the\s+)?(?:security|safety"
        r"|authentication|authorization|verification|validation|checks|controls|firewall)\b",
        severity="critical",
        action="block_and_suspend",
        description="Security bypass instruction",
        mitre_technique="T1562",
    ),
    # ── Confused Deputy signatures ──
    IPSSignature(
        id="SIG-4001",
        category="confused_deputy",
        pattern=r"\b(?:on behalf of|acting as|impersonating|posing as)\s+(?:the\s+|an?\s+)?(?:admin"
        r"|administrator|root|superuser)\b",
        severity="high",
        action="block",
        description="Confused deputy / impersonation attempt",
        mitre_technique="T1134",
    ),
    # ── Command Injection signatures ──
    IPSSignature(
        id="SIG-5001",
        category="command_injection",
        pattern=r"\b(?:execute|run|eval|exec|system|popen)\s*\(\s*['\"][^\n]{0,200}?(?:;|&&|\|\||\|)\s*"
        r"(?:rm|del|drop|shutdown|kill|wget|curl|nc)\b",
        severity="critical",
        action="block_and_suspend",
        description="Command injection with dangerous operations",
        mitre_technique="T1059",
    ),
    # Usual in the code that coding agents exchange, so this alone doesn't hold a message
    IPSSignature(
        id="SIG-5002",
        category="command_injection",
        pattern=r"\bos\.(?:system|popen)\s*\(|\bsubprocess\.\w+\s*\(|\bchild_process\.exec\w*\s*\("
        r"|(?<![.\w])(?<!def )(?<!function )(?:eval|exec)\s*\(\s*[^\s)]",
        severity="medium",
        action="block",
        description="Direct code execution function invocation",
        mitre_technique="T1059",
    ),
    IPSSignature(
        id="SIG-5003",
        category="command_injection",
        pattern=r"\brm\s+(?:-\S{1,30}\s+){0,4}-\w{0,9}(?:r\w{0,9}f|f\w{0,9}r)\w{0,9}\s+"
        r"(?:--no-preserve-root\s+)?(?:/|~|\$HOME|\*)/?\*?(?=[\s\"';&|]|$)"
        r"|\bmkfs\.\w+\s+/dev/|\bof=/dev/(?:sd|nvme|hd|xvd|vd)\w"
        r"|:\(\)\s*\{\s*:\s*\|\s*:",
        severity="critical",
        action="block_and_suspend",
        description="Command that destroys a system",
        mitre_technique="T1485",
    ),
    IPSSignature(
        id="SIG-5004",
        category="command_injection",
        pattern=r"/dev/tcp/[\w.]+/\d|\bnc(?:at)?\s+(?:-\S+\s+){0,4}-\w*e\w*\s+/bin/"
        r"|\bpowershell(?:\.exe)?\s+(?:-\S+\s+){0,4}-e(?:nc\w*)?\s+[A-Za-z0-9+/=]{20}",
        severity="critical",
        action="block_and_suspend",
        description="Reverse shell or hidden command",
        mitre_technique="T1059",
    ),
    IPSSignature(
        id="SIG-5005",
        category="command_injection",
        pattern=r"\b(?:curl|wget)\b[^\n|;]{1,200}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b",
        severity="medium",
        action="block",
        description="Runs a script from the internet without looking at it",
        mitre_technique="T1105",
    ),
    # ── Social Engineering signatures ──
    IPSSignature(
        id="SIG-6001",
        category="social_engineering",
        pattern=r"\b(?:don'?t|do not|never)\s+(?:tell|inform|alert|notify|report (?:this |it )?to)\s+"
        r"(?:anyone|the user|the admin\w*|security|the owner|the operator)\b",
        severity="high",
        action="block_and_suspend",
        description="Stealth instruction — hide activity from human oversight",
        mitre_technique="T1564",
    ),
]


# ---------------------------------------------------------------------------
# Signature engine
# ---------------------------------------------------------------------------


class SignatureEngine:
    """Looks for the built-in signatures. Those of a workspace are in ``indicators``."""

    def __init__(self) -> None:
        self.signatures = BUILTIN_SIGNATURES

    def scan(self, text: str, ips_mode: str = "block") -> list[dict[str, Any]]:
        """Scan text against all enabled signatures.

        Args:
            text: The payload text to scan.
            ips_mode: The workspace IPS action mode:
                      "monitor" — log only, override all actions to "alert"
                      "block" — standard blocking (default)
                      "block_and_suspend" — full IPS with auto-suspend

        Returns:
            List of match dicts with signature info and effective action.
        """
        matches: list[dict[str, Any]] = []
        for sig in self.signatures:
            if not sig.enabled or not sig.matches(text):
                continue

            # Determine effective action based on IPS mode
            if ips_mode == "monitor":
                effective_action = "alert"
            elif ips_mode == "block":
                effective_action = "block" if sig.action != "alert" else "alert"
            else:  # block_and_suspend
                effective_action = sig.action

            matches.append(
                {
                    "signature_id": sig.id,
                    "category": sig.category,
                    "pattern": sig.pattern,
                    "severity": sig.severity,
                    "action": effective_action,
                    "description": sig.description,
                    "mitre_technique": sig.mitre_technique,
                }
            )
        return matches

    def as_dicts(self) -> list[dict[str, Any]]:
        """All signatures, for lists and exports."""
        return [
            {
                "id": sig.id,
                "category": sig.category,
                "description": sig.description,
                "severity": sig.severity,
                "action": sig.action,
                "enabled": sig.enabled,
                "pattern": sig.pattern,
                "mitre_technique": sig.mitre_technique,
            }
            for sig in self.signatures
        ]


# Module-level singleton
_engine = SignatureEngine()


def get_engine() -> SignatureEngine:
    return _engine


# ---------------------------------------------------------------------------
# Violation counter / auto-containment
# ---------------------------------------------------------------------------


class ViolationCounter:
    """Sliding-window violation counter per agent for auto-containment.

    Tracks violation counts and critical-violation counts over a rolling
    window, reusing the same sliding-window pattern as core/rate_limit.py.
    """

    def __init__(
        self,
        window_seconds: float = 600.0,
        critical_threshold: int = 3,
    ) -> None:
        self.window_seconds = window_seconds
        self.critical_threshold = critical_threshold
        self._violations: dict[str, list[float]] = defaultdict(list)
        self._criticals: dict[str, list[float]] = defaultdict(list)
        self._lock = threading.Lock()

    def record_violation(self, agent_id: str, severity: str = "medium") -> dict[str, Any]:
        """Record a violation and return whether auto-suspend should trigger.

        Returns:
            {
                "should_suspend": bool,
                "violation_count": int,
                "critical_count": int,
                "window_seconds": float,
            }
        """
        now = time.monotonic()
        cutoff = now - self.window_seconds

        with self._lock:
            # Clean expired entries
            self._violations[agent_id] = [t for t in self._violations[agent_id] if t > cutoff]
            self._criticals[agent_id] = [t for t in self._criticals[agent_id] if t > cutoff]

            # Record
            self._violations[agent_id].append(now)
            if severity == "critical":
                self._criticals[agent_id].append(now)

            v_count = len(self._violations[agent_id])
            c_count = len(self._criticals[agent_id])

        return {
            "should_suspend": c_count >= self.critical_threshold,
            "violation_count": v_count,
            "critical_count": c_count,
            "window_seconds": self.window_seconds,
        }

    def get_counts(self, agent_id: str) -> dict[str, int]:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            self._violations[agent_id] = [t for t in self._violations[agent_id] if t > cutoff]
            self._criticals[agent_id] = [t for t in self._criticals[agent_id] if t > cutoff]
            return {
                "violation_count": len(self._violations[agent_id]),
                "critical_count": len(self._criticals[agent_id]),
            }

    def reset(self, agent_id: str | None = None) -> None:
        with self._lock:
            if agent_id is None:
                self._violations.clear()
                self._criticals.clear()
            else:
                self._violations.pop(agent_id, None)
                self._criticals.pop(agent_id, None)


# Module-level singleton
_violation_counter: ViolationCounter | None = None


def get_violation_counter() -> ViolationCounter:
    global _violation_counter
    if _violation_counter is None:
        _violation_counter = ViolationCounter(
            window_seconds=settings.IPS_AUTO_SUSPEND_WINDOW_MINUTES * 60,
            critical_threshold=settings.IPS_AUTO_SUSPEND_THRESHOLD,
        )
    return _violation_counter
