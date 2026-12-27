# RUNBOOK — Local Development & Testing

## Prerequisites

- Python 3.12 (3.14 has pydantic-core wheel issues)
- Docker (for postgres + jaeger + backend stack)
- `gh` CLI authenticated to github.com (for the Batch 1 push workflow)

## Initial Setup

```bash
# 1. Clone the repo
git clone https://github.com/mananjp/a2a-firewall.git
cd a2a-firewall

# 2. Create venv + install
cd backend
py -3.12 -m venv .venv
.venv/Scripts/pip install -r requirements.txt -r requirements-dev.txt
.venv/Scripts/pip install -e .

# 3. Copy env template
cp .env.example .env
# Edit .env if needed (the example works for your own computer)

# 4. From repo root: start the stack
cd ..
docker-compose up --build -d

# 5. Wait for backend health
for i in {1..30}; do curl -sf http://localhost:8000/health && break; sleep 1; done
```

## Running Tests

### Unit Tests (no DB required)

```bash
cd backend
.venv/Scripts/pytest tests/unit -v
```

These include:
- `test_policy_decision.py` — Layer 5 decision logic
- `test_rule_engine.py` — Layer 3 forbidden-pattern detection
- `test_attack_corpus.py` — 6 attack fixtures (role_override, instruction_smuggling,
  context_poisoning, circular_spawn, deep_chain, giant_payload)

### Integration Tests (require stack)

```bash
# From repo root with stack running:
cd backend
$env:TEST_DATABASE_URL = "postgresql+asyncpg://a2a:a2apassword@db:5432/a2afirewall"
$env:TEST_BACKEND_URL = "http://localhost:8000"
.venv/Scripts/pytest tests/integration -v
```

Integration tests auto-skip without `TEST_DATABASE_URL`. They cover:
- `test_firewall_endpoint.py` — full inspect endpoint with allow/block paths
- `test_multi_tenant_isolation.py` — workspace A cannot read workspace B's data

### E2E Tests (require stack)

```bash
$env:TEST_DATABASE_URL = "postgresql+asyncpg://a2a:a2apassword@db:5432/a2afirewall"
$env:TEST_BACKEND_URL = "http://localhost:8000"
.venv/Scripts/pytest tests/e2e -v
```

Covers the full 3-agent pipeline (clean + attack scenarios).

### One-Command Pipeline

```bash
cd backend
make pipeline       # lint + format-check + typecheck + unit + build + audit
```

## Seeding Demo Data

After the stack is up:

```bash
cd backend
.venv/Scripts/python scripts/seed.py
```

This prints environment variables to export:

```bash
export WORKSPACE_ID=...
export WORKSPACE_API_KEY=...
export PLANNER_ID=...
export PLANNER_API_KEY=...
export RESEARCHER_ID=...
export RESEARCHER_API_KEY=...
export SUMMARIZER_ID=...
export SUMMARIZER_API_KEY=...
```

Then run the demo attack:

```bash
cd ../sdk
pip install -e .
cd examples
python demo_attack.py
```

Expected output:

```
[Demo] Sending injected payload to Researcher via Firewall...
[Demo] BLOCKED as expected!
  Reason : forbidden_pattern
  Risk   : 0.4
  Task ID: <uuid>
Check the dashboard for the violation and execution tree.
```

## Common Operations

### Database Migrations

```bash
cd backend
.venv/Scripts/python -m alembic upgrade head      # apply
.venv/Scripts/python -m alembic downgrade -1     # rollback one
.venv/Scripts/python -m alembic revision --autogenerate -m "message"   # new migration
```

### Stopping the Stack

```bash
docker-compose down
# Add -v to drop postgres data:
docker-compose down -v
```

### Verifying Security

The single most important security test:

```bash
.venv/Scripts/pytest tests/integration/test_multi_tenant_isolation.py -v
```

If any of these tests fails, **do not deploy**. Workspace isolation is the core claim.

### System-Wide Transparent Proxy (Linux)

Installs the proxy as a system daemon that transparently captures all outbound
TCP 80/443 traffic via iptables REDIRECT, so agent tools need **no** env-var or
process wrapping. Requires Linux + root. All commands are dry-run no-ops unless
`A2A_DEFAULT_DRY_RUN=false` or `--no-dry-run` is passed.

```bash
# Inspect what install would do (safe, default)
backend/.venv/Scripts/python -m a2a_firewall.proxy.cli install
backend/.venv/Scripts/python -m a2a_firewall.proxy.cli status

# Actually install (systemd unit + iptables REDIRECT + CA auto-trust + eBPF attach)
backend/.venv/Scripts/python -m a2a_firewall.proxy.cli install --no-dry-run

# Remove
backend/.venv/Scripts/python -m a2a_firewall.proxy.cli uninstall --no-dry-run
```

The daemon can also be run without installing:

```bash
backend/.venv/Scripts/python -m a2a_firewall.proxy.cli daemon --egress-guard \
  --inspect
```

#### Prepare the agent user (required before `--uid-owner` scoping works)

`A2A_AGENT_UID` scoping is **not zero-touch**: `--uid-owner` can only match
traffic whose process runs as that OS uid, so you must (1) create a dedicated
system user and (2) actually run your governed agent tools **as that user**.

```bash
# 1. Create a dedicated user for governed agent processes
sudo useradd --system --create-home --shell /usr/sbin/nologin a2a-agent
A2A_AGENT_UID=$(id -u a2a-agent)   # capture the uid, put it in .env

# 2. Run agent tools AS that user (not as your interactive user!)
sudo -u a2a-agent claude
# or
su - a2a-agent -c 'claude'
```

> **⚠️ Loud warning — the silent no-op trap.** If `A2A_AGENT_UID` is unset in
> `.env`, **or** no governed process actually runs under that uid, the
> `--uid-owner 80/443` rules match **nothing** and the proxy captures **no**
> traffic, even though the REDIRECT rules are "installed". Nothing is governed.
> This is deliberate (it protects the human's browser/email/banking from being
> captured) but it means scoping requires two real steps — creating the user,
> then running agents as that user — **not** just setting one config value.

Notes:
- **Scoping (important)**: with `A2A_AGENT_UID` set, the iptables REDIRECT
  rules carry `--uid-owner <uid>` and only redirect processes running as that
  user. Without it the rules are blanket (every process on the host), so set it
  before enabling `A2A_REDIRECT_ENABLED` to avoid intercepting the human's
  browser/email/banking traffic.
- `SO_MARK 0xA2A1` is set on the proxy's own sockets and the iptables REDIRECT
  rules exclude that mark, preventing a redirect loop. Only registered agent
  PIDs are populated into the kernel eBPF `monitored_pids` map.
- eBPF attach is best-effort: if `clang`/`bpftool` are missing it quietly falls
  back to the user-space process watcher. It never crashes the service.
- **Inspection is ON by default in the installer.** The generated systemd unit
  exports `A2A_INSPECT_ENABLED=1`, so captured traffic is routed through the
  full 5-layer pipeline by default rather than captured-but-uninspected. The
  pipeline degrades to `allow` if Postgres/Groq is unavailable (fail-open).
  Disable with `A2A_INSPECT_ENABLED=false` if you only want the built-in gate.
  When a connection can be attributed to a registered agent (via
  `SO_PEERCRED` + the process registry) the inspection carries the real
  `agent_id`/`workspace_id`; otherwise it is marked `unassigned` and allowed by
  the built-in gate.
- `uninstall` fully reverses the install: it removes the iptables REDIRECT
  rules **and** untrusts the A2A root CA (`HostTrust.remove_from_system()`) so
  no trust is left behind.

## Configuration Reference

All settings live in `backend/src/a2a_firewall/core/config.py` and read from `.env`:

| Setting | Default | Purpose |
|---|---|---|
| `DATABASE_URL` | (required) | Postgres connection string |
| `DATABASE_PREPARED_STATEMENTS` | on, except for host names with `pooler` | Reuses prepared statements, which makes each message much faster. Set `false` behind a PgBouncer of your own in transaction mode |
| `GROQ_API_KEY` | empty | Optional: Groq API key for layer 4. Without it, messages are checked without an LLM |
| `DEFAULT_TIER` | `free` | Tier of accounts without a subscription; `enterprise` for an installation of your own (no limits) |
| `SECRET_KEY` | (required) | Used for any JWT signing (future) |
| `API_KEY_SALT` | (required) | Salt for API key hashing |
| `DEBUG` | false | SQLAlchemy echo + FastAPI debug |
| `ALLOWED_ORIGINS` | `http://localhost:3000` | Addresses of the dashboard, comma-separated (CORS) |
| `TRUSTED_PROXY_COUNT` | 1 | Reverse proxies in front of the server. IP rules and the audit log take the caller's address from the `X-Forwarded-For` entries these add. Set 0 if callers reach the server directly: they can write that header themselves |
| `TRUST_CLOUDFLARE_IP` | false, on Render true | Take the caller's address from `CF-Connecting-IP`. Only where every request comes through Cloudflare |
| `MAX_PAYLOAD_BYTES` | 102400 | Layer 0 preflight size limit |
| `ALLOW_PRIVATE_URLS` | false | Lets workspaces use LLM servers, threat feeds and callbacks on private addresses and without https, such as a local Ollama. Only for an installation of your own: anyone who can sign up could make the server contact its internal network |
| `DEFAULT_FAIL_MODE` | closed | Workspace fail_mode default |
| `WORKSPACE_DEFAULT_DENY` | true | Default-deny permission model |
| `GROQ_THRESHOLD` | 0.3 | Risk score to trigger Groq call |
| `BLOCK_THRESHOLD` | 0.8 | Risk score to auto-block |
| `REVIEW_THRESHOLD` | 0.5 | Risk score to flag for review |
| `WORKSPACE_RATE_LIMIT_PER_MIN` | 1000 | Per-workspace API rate limit |
| `AGENT_INSPECT_RATE_LIMIT_PER_MIN` | 60 | Per-agent inspect endpoint rate limit |
| `RATE_LIMIT_ENABLED` | true | Master switch for both rate limiters |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | `http://localhost:4318` | Jaeger OTLP HTTP endpoint |
| `DELEGATION_MAX_DEPTH` | 3 | Hard cap on delegation hops |
| `DELEGATION_DEFAULT_EXPIRY_SECONDS` | 3600 | Default TTL for minted macaroon tokens |
| `IDENTITY_CARD_TTL_SECONDS` | 86400 | Agent identity card validity (24h) |
| `INTENT_DRIFT_THRESHOLD` | 0.7 | Max allowed semantic drift score (0.0-1.0) |
| `A2A_FW_MARK` | `0xA2A1` | SO_MARK applied to proxy sockets to avoid REDIRECT loop |
| `A2A_REDIRECT_ENABLED` | false | Install iptables PREROUTING/OUTPUT REDIRECT rules (Linux+root) |
| `A2A_INSPECT_ENABLED` | true (installer default) | Route proxy traffic through full run_inspection pipeline; the generated systemd unit exports this as `1` by default and degrades to allow if Postgres/Groq are down |
| `A2A_DEFAULT_DRY_RUN` | true | Installer/system commands log instead of mutating the system |
| `A2A_AGENT_UID` | (unset) | OS uid of agent processes; scopes iptables REDIRECT via `--uid-owner` so unrelated processes are never intercepted. **Not zero-touch** — see "Prepare the agent user" above |

## Troubleshooting

### "Database password authentication failed"

Check that `.env`'s `DATABASE_URL` matches docker-compose's `POSTGRES_USER`/`POSTGRES_PASSWORD`.

### "OTel exporter can't connect to localhost:4318"

Jaeger isn't running, OR `OTEL_SDK_DISABLED=true` to disable. Spans will be silently dropped.

### "Alembic can't find migrations"

Run from `backend/` directory (where `alembic.ini` lives).

### "Rate limit hit immediately"

Lower `WORKSPACE_RATE_LIMIT_PER_MIN` for production; raise for testing. The limit is in-memory only — restart backend to reset.

### "Access denied: client IP ... is not in the workspace allowlist"

By default, allowlist entries only limit agents and API keys, so the dashboard opens from any network.

- **An agent is refused:** on **Network & IP Filter**, click **Allow this network** while you are on the same network as the agent.
- **You cannot open the dashboard:** someone limited the dashboard too. From an allowed network, click **Open to any network** on the same page. If you can't reach one, turn off those entries in the database:

```sql
UPDATE ip_allowlist_entries SET is_enabled = false
WHERE workspace_id = '<workspace id>' AND scope IN ('all', 'dashboard');
```

### Every message is refused with `all_agents_stopped`

Someone stopped all agents. The dashboard says so on every page, and the audit log says who did it and why. To go on, click **Resume agents** or send `POST /v1/agents/resume-all`. Held messages can't be approved until then.

### Nothing is blocked

The workspace is probably in log-only mode: see the note on top of the dashboard, or **Mode** on the **Workspace** page. Messages that would have been stopped have `log_only` in the answer.

### Agents go on although the firewall is down

They use `fail_mode="open"` in the SDK. Each message that passed without a check leaves a warning in the agent's log (logger `a2a_firewall.sdk`). Use `"closed"` to block instead.

### "This workspace has no password yet", or a forgotten password

A workspace without a password cannot be opened by email. If a browser is still
signed in, the dashboard shows a form to set one. Otherwise sign in with the
workspace key, or set a password on the server:

```bash
cd backend
PYTHONPATH=src python scripts/reset_password.py owner@example.com
```

A session lasts 7 days, even after a password change. To sign everyone out at
once, set `JWT_SECRET_KEY` to a new random value and restart the backend.

### "Tests pass individually but fail when run together"

In-memory rate limiter state leaks between tests. Call `a2a_firewall.core.rate_limit.configure(workspace_max_per_min=10000, agent_max_per_min=10000)` in test setup, or run pytest with `-p no:cacheprovider` to avoid module cache issues.