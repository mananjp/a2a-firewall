"""CLI wrapper for the MCP stdio gateway.

Usage:
    python -m a2a_firewall.mcp wrap --allowed-paths /path -- \\
        npx -y @modelcontextprotocol/server-filesystem /path
"""

from __future__ import annotations

import argparse
import asyncio
import sys

from a2a_firewall.mcp.models import MCPPolicy
from a2a_firewall.mcp.stdio_gateway import MCPStdioGateway


def _names(values: list[str]) -> list[str]:
    """The names in options like ``--blocked-tools a,b --blocked-tools c``."""
    return [name.strip() for value in values for name in value.split(",") if name.strip()]


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="python -m a2a_firewall.mcp", description="A2A Firewall MCP Gateway CLI"
    )
    wrap = parser.add_subparsers(dest="command", required=True).add_parser(
        "wrap",
        help="Wrap a stdio MCP server subprocess with A2A governance",
        usage="%(prog)s [options] -- server-command [arguments]",
    )
    wrap.add_argument("--read-only", action="store_true", help="Enforce read-only mode for tools")
    for option, text in (
        ("--allowed-paths", "Folders that the tools may use; other paths are refused"),
        ("--allowed-tools", "The only tools that may be used"),
        ("--blocked-tools", "Tools that may not be used"),
    ):
        wrap.add_argument(option, action="append", default=[], metavar="A,B", help=text)
    wrap.add_argument(
        "--redact-results",
        action="store_true",
        help="Blank out personal data in what the tools answer",
    )

    given = sys.argv[1:]
    end = given.index("--") if "--" in given else len(given)
    args, server_command = parser.parse_args(given[:end]), given[end + 1 :]
    if not server_command:
        wrap.error("put the command that starts the MCP server after --")

    policy = MCPPolicy(
        read_only_mode=args.read_only,
        allowed_paths=_names(args.allowed_paths),
        allowed_tools=_names(args.allowed_tools) or None,
        redact_results=args.redact_results,
    )
    policy.blocked_tools += _names(args.blocked_tools)
    sys.exit(asyncio.run(MCPStdioGateway(server_cmd=server_command, policy=policy).run()))


if __name__ == "__main__":
    main()
