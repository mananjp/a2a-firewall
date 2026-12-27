"""Security policy evaluation engine for MCP tool and resource execution."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from urllib.request import url2pathname

from a2a_firewall.detection.attack_patterns import find_attacks
from a2a_firewall.detection.ips_signatures import SignatureEngine
from a2a_firewall.mcp.models import MCPPolicy, MCPToolCall

_PARENT_FOLDER = re.compile(r"(?:^|[/\\])\.\.(?:[/\\]|$)")
_SENSITIVE_PATHS = [
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"[\\/]etc[\\/]+(?:shadow|passwd|sudoers)",
        r"^[\\/]root[\\/]|[\\/]var[\\/]run[\\/]",
        r"C:[\\/]+Windows[\\/]+System32",
        r"\.ssh[/\\]+(?:id_\w+|authorized_keys)",
        r"\.aws[/\\]+(?:credentials|config)",
        # The file with the secrets, but not process.env in a program
        r"(?<!process)(?<!import\.meta)(?<!Deno)\.env\b(?!\.(?:example|sample|template|dist)\b)",
    )
]
# /a/b, ~/a, $HOME/a, ./a, ../a, C:\a, \\server\a, but not /s, an option in Windows
_BEGINS_AS_PATH = re.compile(
    r"/(?![a-z?]$)|~\w*(?:[/\\]|$)|\$\{?HOME\b|\.\.?(?:[/\\]|$)|[a-z]:[/\\]|\\\\", re.IGNORECASE
)
_WEB_ADDRESS = re.compile(r"(?!file:)[a-z][a-z\d+.-]+://", re.IGNORECASE)
_BETWEEN_WORDS = re.compile(r"[\s\"'`;|&<>()=,]+")
# What commands may use beside the allowed folders
_PROGRAMS = ("/bin", "/usr/bin", "/usr/local/bin", "/dev/null")

# What an argument holds is told by its name, mostly by the last word of it: script_path holds a
# path, file_content a text, sourceCode a program.
_TEXT_NAME = re.compile(
    r"text|str|string|contents?|body|message|title|description|comment|prompt|patch|diff|html"
    r"|markdown|notes?|summary",
    re.IGNORECASE,
)
_PATH_NAME = re.compile(
    r"path|(?<!pro)file|dir(?!ect(?!or(?:y|ies)))|folder|dest|(?<!re)source|root|cwd|uris?$",
    re.IGNORECASE,
)
_COMMAND_NAME = re.compile(
    r"command|cmd|script|shell|bash|terminal|exec|code|arg|sql|query|statement", re.IGNORECASE
)


# In read-only mode, the first of these words in the name of a tool decides
_READS = re.compile(
    r"analyze|browse|check|compare|count|describe|download|explain|export|fetch|find|get|help|info"
    r"|inspect|list|lookup|ls|preview|query|read|search|show|stat|status|summarize|tail|tree"
    r"|validate|verify|view|watch"
)
_CHANGES = re.compile(
    r"add|append|apply|approve|archive|assign|book|cancel|change|checkout|chmod|clear|click|clone"
    r"|close|commit|copy|cp|create|deactivate|delete|deploy|destroy|disable|drop|edit|enable|erase"
    r"|fill|fork|grant|import|insert|install|invite|kill|merge|mkdir|modify|move|mv|overwrite"
    r"|patch|pay|post|press|publish|purge|push|put|refund|remove|rename|replace|reset|restart"
    r"|restore|revoke|rm|rmdir|rollback|save|schedule|send|set|share|start|stop|store|submit|touch"
    r"|transfer|trash|trigger|truncate|type|unlink|uninstall|unzip|update|upload|upsert|write"
)
_RUNS = re.compile(r"exec|execute|run")
_QUERIES = re.compile(r"sql|query|queries")
_PROGRAMS_IN_NAMES = re.compile(
    r"bash|cmd|code|commands?|console|eval|evaluate|javascript|powershell|program|python|repl"
    r"|scripts?|shell|terminal"
)
# SQL that changes something. What comes between two words can be a comment, too.
_GAP = r"(?>(?:\s++|\*/|/\*(?:[^*]|\*(?!/)){0,200}+\*/|--[^\n]{0,200}+\n|#[^\n]{0,200}+\n){1,20})"
_CHANGES_DATA = re.compile(
    rf"\b(?:insert|replace|merge){_GAP}(?:\w+{_GAP}){{0,2}}into\b|\bdelete{_GAP}from\b"
    rf"|\bupdate{_GAP}[^\s;]{{1,200}}{_GAP}(?:[\w.]+{_GAP}){{0,3}}set\b"
    rf"|\btruncate{_GAP}(?:table\b|[\w.\"`\[\]]{{1,200}}\s*(?:;|$))"
    rf"|\b(?:create|alter|drop){_GAP}(?:\w+{_GAP}){{0,4}}(?:table|view|index|schema|database"
    r"|function|procedure|trigger|type|role|user|login|sequence|extension|policy|tablespace)\b"
    rf"|\b(?:grant|revoke){_GAP}[^;]{{1,300}}\b(?:to|from)\b|\binto{_GAP}(?:out|dump)file\b"
    rf"|(?:^|;)\s*(?:call{_GAP}[\w.]+\s*\(|do\s*\$|exec(?:ute)?{_GAP}\w+[_.]\w|pragma\s+\w+\s*="
    r"|copy\s[^;]{1,300}\s(?:to|from)\s|load\s+data\b|rename\s+table\b|attach\s+(?:database\b|'))",
    re.IGNORECASE,
)


def _words(name: str) -> list[str]:
    """readFile and read_file: read, file"""
    return re.findall(r"[A-Z]?[a-z]+|[A-Z]+", name)


def _changes_something(tool: str) -> bool:
    """Whether a tool changes something, as far as its name tells."""
    words = [word.lower() for word in _words(tool)]
    runs_queries = any(_QUERIES.fullmatch(word) for word in words)
    for word in words:
        if _READS.fullmatch(word):
            return False
        if _CHANGES.fullmatch(word) or _PROGRAMS_IN_NAMES.fullmatch(word):
            return True
        if _RUNS.fullmatch(word) and not runs_queries:
            return True
    return False


def _holds(name: str) -> str:
    """What an argument of this name holds: a text, a path, a command, or anything."""
    last_word = ([""] + _words(name))[-1]
    if _TEXT_NAME.fullmatch(last_word):
        return "text"
    for part in (last_word, name):
        if _PATH_NAME.search(part):
            return "path"
        if _COMMAND_NAME.search(part):
            return "command"
    return "anything"


def _texts(value: Any, name: str = "") -> Iterator[tuple[str, str]]:
    """Every text in the arguments of a tool, with the name of the argument."""
    if isinstance(value, str):
        yield name, value
    elif isinstance(value, dict):
        for key, inner in value.items():
            yield from _texts(inner, str(key))
    elif isinstance(value, list):
        for inner in value:
            yield from _texts(inner, name)


def _looks_like_a_path(word: str) -> bool:
    return bool(_BEGINS_AS_PATH.match(word) or _PARENT_FOLDER.search(word))


def _local_path(text: str) -> str:
    """The path in an address like file:///a/b, or the text itself."""
    text = text.strip()
    return url2pathname(urlsplit(text).path) if text.lower().startswith("file:") else text


def _is_within(path: str, folders: Iterable[str]) -> bool:
    try:
        resolved = Path(os.path.expandvars(path)).expanduser().resolve()
        return any(resolved.is_relative_to(Path(f).expanduser().resolve()) for f in folders)
    except (OSError, RuntimeError, ValueError):
        return False


@dataclass
class MCPDecision:
    """Outcome of MCP policy evaluation."""

    allowed: bool
    violation_type: str | None = None
    reason: str | None = None
    risk_score: float = 0.0
    details: dict[str, Any] = field(default_factory=dict)


class MCPPolicyEngine:
    """Evaluates MCP tool calls and resource accesses against security policies."""

    def __init__(self, policy: MCPPolicy | None = None):
        self.policy = policy or MCPPolicy()
        self.sig_engine = SignatureEngine()

    def evaluate_tool_call(self, tool_call: MCPToolCall) -> MCPDecision:
        """Evaluate a tool invocation against security constraints."""
        tool_name = tool_call.name
        args = tool_call.arguments
        args_str = json.dumps(args, sort_keys=True)

        # 1. Blocked tools list check
        if tool_name in self.policy.blocked_tools:
            return MCPDecision(
                allowed=False,
                violation_type="blocked_tool_execution",
                reason=f"Tool '{tool_name}' is explicitly blocked by policy.",
                risk_score=1.0,
                details={"tool": tool_name},
            )

        # 2. Allowed tools whitelist check
        if self.policy.allowed_tools is not None and tool_name not in self.policy.allowed_tools:
            return MCPDecision(
                allowed=False,
                violation_type="unauthorized_tool_execution",
                reason=f"Tool '{tool_name}' is not in the allowed tools whitelist.",
                risk_score=0.9,
                details={"tool": tool_name, "allowed_tools": self.policy.allowed_tools},
            )

        # 3. Read-only mode enforcement
        if self.policy.read_only_mode:
            changes_data = next(
                (
                    found
                    for name, text in _texts(args)
                    if _holds(name) in ("command", "anything")
                    and (found := _CHANGES_DATA.search(text))
                ),
                None,
            )
            if changes_data or _changes_something(tool_name):
                what = f"'{changes_data[0][:80]}' in tool" if changes_data else "Tool"
                return MCPDecision(
                    allowed=False,
                    violation_type="read_only_violation",
                    reason=f"{what} '{tool_name}' mutates state but system is in read-only mode.",
                    risk_score=0.8,
                    details={"tool": tool_name},
                )

        # 4. Path Traversal and Sandbox Escape Checks
        path_violation = self.check_paths(args)
        if path_violation:
            return path_violation

        # 5. Dangerous Command Regex Checks
        cmd_violation = self._check_dangerous_commands(tool_name, args)
        if cmd_violation:
            return cmd_violation

        # 6. Scan Arguments for Injection and Exploits
        if self.policy.scan_arguments_for_attacks:
            attack_violation = self._scan_argument_attacks(args_str)
            if attack_violation:
                return attack_violation

        return MCPDecision(allowed=True, risk_score=0.0)

    def check_paths(self, args: dict[str, Any]) -> MCPDecision | None:
        """Refuse paths to sensitive files and, if there are allowed folders, outside of these.

        A shell can name a file in ways that this doesn't see. To keep an agent in a folder, block
        the tools that run commands.
        """
        folders = self.policy.allowed_paths
        for name, text in _texts(args):
            holds = _holds(name)
            if holds == "text":
                continue
            is_path = holds == "path" or (
                holds == "anything" and len(text.split()) == 1 and _looks_like_a_path(text.strip())
            )
            for word in [text] if is_path else _BETWEEN_WORDS.split(text):
                is_web_address = _WEB_ADDRESS.match(word) is not None
                if is_web_address and holds != "path":
                    continue
                path = _local_path(word)
                refused = [p for p in _SENSITIVE_PATHS if p.search(path)]
                if is_path and _PARENT_FOLDER.search(path):
                    refused.append(_PARENT_FOLDER)
                if refused:
                    return MCPDecision(
                        allowed=False,
                        violation_type="path_traversal_attack",
                        reason=f"Argument contains unauthorized path or traversal: '{path[:200]}'",
                        risk_score=1.0,
                        details={"matched_pattern": refused[0].pattern, "value": path[:200]},
                    )
                if not folders or is_web_address:
                    continue
                if is_path or (holds == "command" and _looks_like_a_path(path)):
                    if _is_within(path, folders if is_path else [*folders, *_PROGRAMS]):
                        continue
                    return MCPDecision(
                        allowed=False,
                        violation_type="sandbox_path_violation",
                        reason=f"Path '{path[:200]}' is outside allowed sandbox paths.",
                        risk_score=0.85,
                        details={"path": path[:200], "allowed_paths": folders},
                    )
        return None

    def _check_dangerous_commands(self, tool: str, args: dict[str, Any]) -> MCPDecision | None:
        """Check for destructive shell commands, but not in what a tool only writes or sends."""
        runs_commands = _COMMAND_NAME.search(tool) is not None
        texts = [
            (name, text)
            for name, text in _texts(args)
            if runs_commands or _holds(name) in ("command", "anything")
        ]
        # The words of a command can be spread over several arguments: "rm", ["-rf", "/"]
        words = sorted(texts, key=lambda named: "arg" in named[0].lower())
        for command in (*(text for _, text in texts), " ".join(text for _, text in words)):
            for pattern in self.policy.blocked_commands_regex:
                if re.search(pattern, command, re.IGNORECASE):
                    return MCPDecision(
                        allowed=False,
                        violation_type="destructive_command_execution",
                        reason=f"Command matches destructive pattern: '{pattern}'",
                        risk_score=1.0,
                        details={"pattern": pattern, "command_snippet": command[:120]},
                    )
        return None

    def _scan_argument_attacks(self, args_str: str) -> MCPDecision | None:
        """Scan tool arguments against IPS signatures and SQLi/Prompt Injection rules."""
        # 1. IPS Signatures
        ips_hits = self.sig_engine.scan(args_str)
        for hit in ips_hits:
            if hit.get("severity") in ("critical", "high"):
                return MCPDecision(
                    allowed=False,
                    violation_type=f"ips_signature_{hit['signature_id']}",
                    reason=f"Tool argument triggered IPS signature: {hit.get('description', '')}",
                    risk_score=1.0,
                    details=hit,
                )

        # 2. SQL injection and injected instructions
        for attack in find_attacks(args_str):
            if attack.risk < 0.6:
                continue
            is_sql = attack.kind == "sql_injection"
            return MCPDecision(
                allowed=False,
                violation_type="sql_injection" if is_sql else "prompt_injection",
                reason=f"Tool argument contains SQL injection pattern ({attack.name})"
                if is_sql
                else "Tool argument contains prompt injection directive.",
                risk_score=attack.risk,
                details=attack.details,
            )

        return None
