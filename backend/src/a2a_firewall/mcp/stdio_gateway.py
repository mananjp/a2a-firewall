"""Stdio Transparent Gateway for Model Context Protocol (MCP) servers.

Interprets and governs JSON-RPC 2.0 messages over standard I/O streams between AI agents
and MCP tool servers.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import shutil
import sys
import threading
from collections.abc import Callable, Iterator
from typing import Any

from a2a_firewall.detection.attack_patterns import find_attacks
from a2a_firewall.mcp.models import JSONRPCResponse, MCPPolicy, MCPToolCall
from a2a_firewall.mcp.policy_engine import MCPDecision, MCPPolicyEngine
from a2a_firewall.proxy.response_scanner import redact_response_json

logger = logging.getLogger("a2a_firewall.mcp.stdio")

_LONGEST_MESSAGE = 256 * 1024 * 1024  # bytes; tools answer with whole files and pictures
_SECONDS_TO_FINISH = 5.0  # for the server, once the client has left


def _texts(value: Any) -> Iterator[str]:
    """Every text in an answer of the server, but not pictures and other files in it."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, inner in value.items():
            if key not in ("data", "blob") or not isinstance(inner, str):
                yield from _texts(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from _texts(inner)


def _redacted(value: Any) -> Any:
    """The same answer without personal data."""
    if isinstance(value, str):
        return redact_response_json(value)
    if isinstance(value, dict):
        return {
            key: inner if key in ("data", "blob") else _redacted(inner)
            for key, inner in value.items()
        }
    return [_redacted(inner) for inner in value] if isinstance(value, list) else value


class MCPStdioGateway:
    """Intercepts and enforces security policies on stdio-based MCP server subprocesses."""

    def __init__(
        self,
        server_cmd: list[str],
        policy: MCPPolicy | None = None,
        on_violation: Callable[[MCPToolCall, MCPDecision], None] | None = None,
    ):
        self.server_cmd = server_cmd
        self.policy_engine = MCPPolicyEngine(policy=policy)
        self.on_violation = on_violation

    async def handle_client_message(self, line: str) -> str | None:
        """Process an incoming JSON-RPC line from client.

        Returns synthetic JSON-RPC error response string if blocked,
        or None if allowed to forward to the backend process.
        """
        try:
            message = json.loads(line)
        except ValueError:
            return None  # nothing that a server would act on
        if not isinstance(message, dict):
            return self._error(None, -32600, "Send one message at a time, not a batch")

        method, params = message.get("method"), message.get("params")
        if method not in ("tools/call", "resources/read"):
            return None
        if not isinstance(params, dict):
            return self._error(message.get("id"), -32602, f"{method} needs an object as params")

        if method == "resources/read":
            call = MCPToolCall(name=method, arguments=params, rpc_id=message.get("id"))
        else:
            call = MCPToolCall(
                name=str(params.get("name", "")),
                arguments=params.get("arguments") or {},
                rpc_id=message.get("id"),
            )
        try:
            if method == "resources/read":
                decision = self.policy_engine.check_paths(params)
            else:
                decision = self.policy_engine.evaluate_tool_call(call)
        except Exception as e:  # a call that couldn't be checked doesn't reach the tool
            logger.exception("The MCP call '%s' could not be checked", call.name)
            decision = MCPDecision(
                allowed=False,
                violation_type="inspection_failed",
                reason=f"The call could not be checked ({type(e).__name__}).",
                risk_score=1.0,
            )
        if decision is None or decision.allowed:
            return None

        logger.warning(
            "A2A Firewall BLOCKED MCP Tool Call '%s': %s (%s)",
            call.name,
            decision.violation_type,
            decision.reason,
        )
        if self.on_violation:
            self.on_violation(call, decision)
        return self._error(call.rpc_id, -32000, str(decision.reason), decision)

    def handle_server_message(self, line: bytes) -> bytes:
        """What the client gets for a line of the server.

        An answer with instructions for the agent, such as a web page that tells it to ignore its
        orders, is replaced by an error.
        """
        try:
            message = json.loads(line)
        except ValueError:
            return line  # nothing that a client would act on
        if not isinstance(message, dict) or not ("result" in message or "error" in message):
            return line

        answer = message.get("result", message.get("error"))
        for attack in find_attacks("\n".join(_texts(answer))):
            if attack.kind == "injection" and attack.risk >= 0.8:
                logger.warning("A2A Firewall BLOCKED an answer of the MCP server: %s", attack.name)
                reason = "The answer of the tool contains instructions for the agent."
                decision = MCPDecision(False, "prompt_injection", reason, attack.risk)
                return self._error(message.get("id"), -32001, reason, decision).encode()

        if self.policy_engine.policy.redact_results and "result" in message:
            message["result"] = _redacted(answer)
            return json.dumps(message).encode()
        return line

    @staticmethod
    def _error(rpc_id: Any, code: int, reason: str, decision: MCPDecision | None = None) -> str:
        data = decision and {
            "violation_type": decision.violation_type,
            "risk_score": decision.risk_score,
            "details": decision.details,
        }
        message = f"A2A Firewall Security Block: {reason}"
        return json.dumps(JSONRPCResponse.error_response(rpc_id, code, message, data).to_dict())

    async def run(self) -> int:
        """Pass messages between the client and the server until one of them ends."""
        program = (
            shutil.which(self.server_cmd[0]) or self.server_cmd[0]
        )  # npx is npx.cmd in Windows
        server = await asyncio.create_subprocess_exec(
            program,
            *self.server_cmd[1:],
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            limit=_LONGEST_MESSAGE,
        )
        calls = asyncio.create_task(self._pass_on_calls(server))
        answers = asyncio.create_task(self._pass_on_answers(server))
        await asyncio.wait({calls, answers}, return_when=asyncio.FIRST_COMPLETED)

        ended = asyncio.create_task(server.wait())
        for stop in (server.terminate, server.kill):
            await asyncio.wait({ended}, timeout=_SECONDS_TO_FINISH)
            if ended.done():
                break
            stop()
        await asyncio.wait({answers}, timeout=_SECONDS_TO_FINISH)
        for task in (calls, answers):
            if task.done():
                task.result()  # raises what went wrong, if anything did
            task.cancel()
        return await ended

    async def _pass_on_calls(self, server: asyncio.subprocess.Process) -> None:
        assert server.stdin is not None
        loop, calls = asyncio.get_running_loop(), asyncio.StreamReader(limit=_LONGEST_MESSAGE)

        def read() -> None:  # in a thread: asyncio cannot wait for standard input in Windows
            with contextlib.suppress(RuntimeError):  # the loop has ended
                while chunk := os.read(sys.stdin.fileno(), 65536):
                    loop.call_soon_threadsafe(calls.feed_data, chunk)
                loop.call_soon_threadsafe(calls.feed_eof)

        threading.Thread(target=read, daemon=True).start()
        with contextlib.suppress(ConnectionError):  # the server has ended
            while line := await calls.readline():
                refusal = await self.handle_client_message(line.decode("utf-8", errors="replace"))
                if refusal is not None:
                    self._to_client(refusal.encode())
                else:
                    server.stdin.write(line)
                    await server.stdin.drain()
            server.stdin.close()

    async def _pass_on_answers(self, server: asyncio.subprocess.Process) -> None:
        assert server.stdout is not None
        while line := await server.stdout.readline():
            self._to_client(await asyncio.to_thread(self.handle_server_message, line))

    @staticmethod
    def _to_client(message: bytes) -> None:
        sys.stdout.buffer.write(message.rstrip(b"\r\n") + b"\n")
        sys.stdout.buffer.flush()
