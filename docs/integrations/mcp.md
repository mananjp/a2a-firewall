# Model Context Protocol (MCP) Governance Guide — A2A Firewall

Check the tool calls of Claude Desktop, Cursor and other MCP clients before they reach the tools, and check what the tools answer, with the `a2a_firewall.mcp` gateway.

---

## 🎯 What the gateway does

When a model uses MCP tools, it writes the arguments itself. A prompt injection or a mistake can make it:
- read files it shouldn't (`read_file("../../../etc/shadow")`),
- run **destructive commands** (`execute_command("rm -rf /")`, `curl … | sh`),
- change data although it should only read (`query("UPDATE users SET admin = true")`),
- follow orders that are hidden in a web page or a file which a tool returned.

The gateway is a small program between the MCP client and the MCP server. It starts the server, passes the messages on, and answers a call it doesn't allow with an error, so that the server never sees it.

```
┌─────────────────┐    tools/call, resources/read    ┌──────────────────────┐        allowed calls        ┌────────────────┐
│   MCP client    │ ───────────────────────────────► │   A2A MCP Gateway    │ ──────────────────────────► │   MCP server   │
│ (Claude, Cursor)│ ◄─────────────────────────────── │ (checks both ways)   │ ◄────────────────────────── │  (your tools)  │
└─────────────────┘   answers, or an error -32000    └──────────────────────┘           answers           └────────────────┘
```

It works for servers that are started as a program (`stdio`). It needs no account and no A2A Firewall server: nothing leaves your computer. What it blocks is written to its log (stderr), not to the dashboard.

---

## 📦 1. Install it

```bash
git clone https://github.com/mananjp/a2a-firewall.git
cd a2a-firewall/backend
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt -e .
python -m a2a_firewall.mcp wrap --help
```

MCP clients start programs without your virtual environment. In the settings below, replace `/path/to` so that `command` is the Python of this environment: `/path/to/a2a-firewall/backend/.venv/bin/python`, or on Windows `C:\\path\\to\\a2a-firewall\\backend\\.venv\\Scripts\\python.exe` (JSON needs double backslashes).

---

## 💻 2. Claude Desktop

In `claude_desktop_config.json`, put the gateway in front of the command of the server:

```json
{
  "mcpServers": {
    "filesystem-governed": {
      "command": "/path/to/a2a-firewall/backend/.venv/bin/python",
      "args": [
        "-m", "a2a_firewall.mcp", "wrap",
        "--allowed-paths", "/home/user/workspace,/home/user/projects",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/home/user/workspace", "/home/user/projects"
      ]
    },
    "postgres-governed": {
      "command": "/path/to/a2a-firewall/backend/.venv/bin/python",
      "args": [
        "-m", "a2a_firewall.mcp", "wrap",
        "--read-only",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-postgres", "postgresql://reader:password@localhost:5432/analytics"
      ]
    }
  }
}
```

## 💻 3. Cursor

The same entries go into `.cursor/mcp.json` of a project, or `~/.cursor/mcp.json` for all of them.

---

## 🛡️ Options

They come before `--`; the command that starts the server comes after it.

| Option | What it does | Without it |
|:---|:---|:---|
| `--allowed-paths A,B` | Tools may only use paths in these folders. | No limit, but paths to secrets are refused (see below) |
| `--allowed-tools A,B` | Only these tools can be used. | All tools |
| `--blocked-tools A,B` | These tools can't be used. | None |
| `--read-only` | Refuses tools whose name says that they change something (`write_file`, `create_issue`, `execute_command`) and SQL statements that do (`UPDATE`, `DROP`, …). | Off |
| `--redact-results` | Replaces personal data in the answers, such as card numbers and email addresses. | Off |

**Always checked:**
- paths to secrets and system files (`/etc/shadow`, `~/.ssh/id_rsa`, `~/.aws/credentials`, `.env`) and paths with `..`,
- destructive commands (`rm -rf /`, `curl … | sh`, `DROP DATABASE`),
- SQL injection and known attacks in the arguments,
- answers with instructions for the model ("ignore all previous instructions"). The client gets the error `-32001` instead of such an answer.

**What it can't do:**
- A shell can name a file in more ways than the gateway can recognise. If a server has a tool that runs commands, `--allowed-paths` won't keep it in a folder. Block that tool with `--blocked-tools`.
- `--read-only` goes by names and SQL statements. It can't know what a stored function or a script does. Use a database account that may only read as well.

---

## 📊 What the model sees when a call is blocked

A standard JSON-RPC error with the reason, so it can go on in another way:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "error": {
    "code": -32000,
    "message": "A2A Firewall Security Block: Path '/home/user/other/secret.txt' is outside allowed sandbox paths.",
    "data": {
      "violation_type": "sandbox_path_violation",
      "risk_score": 0.85,
      "details": {
        "path": "/home/user/other/secret.txt",
        "allowed_paths": ["/home/user/workspace"]
      }
    }
  }
}
```

The other values of `violation_type` are `path_traversal_attack`, `destructive_command_execution`, `blocked_tool_execution`, `unauthorized_tool_execution`, `read_only_violation`, `sql_injection`, `prompt_injection` and `inspection_failed` (the call couldn't be checked, so it wasn't passed on), and `ips_signature_…` for known attacks.
