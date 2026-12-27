# Onboarding Guide

How a company starts with A2A Firewall: first watch without any effect on the agents, then enforce. Two weeks of watching are usually enough to see every regular task of an agent at least once.

| Step | What happens | Effect on your agents |
| :--- | :--- | :--- |
| 1. Install | Server and dashboard run in your own network | None |
| 2. Connect | Agents send their messages through the firewall | About 50 ms per message, measured on a laptop |
| 3. Watch | Log-only mode records what would have been stopped | None |
| 4. Decide | You allow what is right and fix what isn't | None |
| 5. Enforce | Messages that break a rule are blocked or wait for a person | As decided |

---

## 1. Install

Follow the [quickstart](../README.md#-quickstart). It is made for your own computer. For a server that other people and agents reach, do this before the first start:

1. In `backend/.env`, set your own `SECRET_KEY` and `API_KEY_SALT`, and `DEBUG=false`. With the example values and `DEBUG=false`, the server refuses to start.
2. Create a file `.env` next to `docker-compose.yml`. The database takes the password on its first start, so choose it now:

   ```bash
   POSTGRES_PASSWORD=<letters and digits only>
   BIND_ADDRESS=127.0.0.1
   ```

   With this address, ports 3000 and 8000 answer only on the server itself, so everything goes through your HTTPS proxy.
3. Put an HTTPS proxy in front. This is the whole configuration for [Caddy](https://caddyserver.com) on the same server:

   ```
   firewall.example.com {
       @api path /v1/* /scim/* /health
       reverse_proxy @api 127.0.0.1:8000
       reverse_proxy 127.0.0.1:3000
   }
   ```

People and agents then use the same address, and agents keep working while the dashboard restarts. IP rules and the audit log get the caller's address from the proxy; with more than one proxy, set `TRUSTED_PROXY_COUNT`.

The [runbook](RUNBOOK.md) lists all settings, the [backup guide](database_backup_runbook.md) covers the database.

Then, in the dashboard:

1. Create your workspace under **Provision**.
2. On **Workspace**, set **Mode** to **Log only** and save. A note on every page now says that the firewall lets everything pass.
3. On **Access & RBAC**, invite your colleagues. The link works once and expires after 7 days; send it to them yourself.

| Role | What they can do |
| :--- | :--- |
| `viewer` | See the dashboard. Cannot open held messages or change anything. |
| `developer` | Register agents and run simulations. |
| `auditor` | Read and export logs, and see held messages. Cannot change anything. |
| `soc_analyst` | Handle alerts, approve or reject held messages, stop all agents. |
| `security_admin` | All of the above, plus policies, the mode, network rules, retention and compliance. |
| `admin` | Everything except billing, which belongs to the workspace owner. |

The workspace key and API keys have full access, whatever the role of the person using them. Give them only to services that need them. Your identity provider can also create and deactivate people through SCIM 2.0; single sign-on is not available yet.

## 2. Connect your agents

On **Agent Registry**, register each agent and copy its key; it is shown only once. Fill in what an auditor asks first:

- **Owner**: the person who answers for the agent.
- **Purpose**: what it is for, in one sentence.
- **Autonomy**: whether it only suggests, acts after a person agreed, or acts on its own.

Then send its messages through the firewall, with the [Python or TypeScript SDK](../README.md#-sdk-installation--usage), the [API](../README.md#-api-reference) or a [framework guide](../README.md#-framework-integrations).

**If the firewall can't be reached**, the SDK decides by its `fail_mode`. During a trial, choose `open`: the message passes without a check, with a warning in the agent's log. With `closed`, it is blocked. A request that the firewall refuses, for example because the key is wrong or the agent is suspended, is an error in both cases.

Optionally, an agent can sign its messages with an Ed25519 key. The firewall then recognises messages that were changed or sent by someone else.

## 3. Watch in log-only mode

Every message goes through the same checks as later. The agent always gets `"decision": "allow"`; the real verdict is stored, and also returned as `log_only`:

```json
{
  "decision": "allow",
  "allowed_to_proceed": true,
  "log_only": {"decision": "block", "reason": "permission_denied"}
}
```

What you see in the dashboard:

- **Overview** marks these messages with "would block" or "would hold", and the note on top counts them.
- **Evidence Envelopes** has the signed record of each decision.

The numbers of a whole period come from the API, for your own report:

```bash
curl "https://firewall.example.com/v1/compliance/activity?start=2027-01-04&end=2027-01-18" \
  -H "Authorization: Bearer <key>"
```

They contain each agent with its owner, the permissions it has and those it used, connections that nobody allowed, findings with the ids of their evidence, and what a person approved. There is no message content in them.

What log-only mode does **not** change:

- **What a person stopped stays stopped**: suspended agents, quarantined workflows, and "stop all agents".
- The limit of messages per minute, and network rules, still refuse requests.
- The **transparent proxy** and the **MCP gateway** have checks of their own, which block in every mode. Leave them out while you only want to watch.

A message that passed in log-only mode is judged again when it is sent again in enforce mode.

## 4. Decide

Go through what would have been stopped, the most frequent first:

| Finding | What to do |
| :--- | :--- |
| `sender_not_permitted` | The verdict is `permission_denied`. Is this connection right? If yes: **Agent Registry → May send to**. If not, the agent does something it shouldn't. |
| `unknown_receiver` | Register the receiver, or correct the name in the agent. |
| `sensitive_resource_access` | The agent moves money or changes sensitive data. Decide whether a person should approve this. |
| Personal data, secrets | Remove them from the message, or hide them with a [DLP rule](../README.md#-core-capabilities). |
| Attack patterns | Look at the evidence. If your agents send such text for a good reason, tell the people who run the firewall before you allow it. |

Then add the rules your company needs under **Firewall Policies** and, if your agents report their costs, monthly budgets under **Spend & Budgets**.

## 5. Enforce

When nothing would be stopped that should pass, set **Mode** to **Enforce**. Switch at a quiet time, with someone watching **Review Queue** on the first day, and choose what the SDK does when the firewall can't be reached (`fail_mode`). You can go back to log-only mode at any time.

**If something goes wrong**: **Agent Registry → Stop all agents** refuses every message in every mode until someone resumes them. It needs the role `soc_analyst` or higher, or a key:

```bash
curl -X POST https://firewall.example.com/v1/agents/stop-all \
  -H "Authorization: Bearer <key>" -H "Content-Type: application/json" \
  -d '{"reason": "Wrong refunds since 14:00"}'

curl -X POST https://firewall.example.com/v1/agents/resume-all -H "Authorization: Bearer <key>"
```

It stops messages that go through the firewall. An agent that also has other ways to reach a system can still use those, so remove its other credentials. Who stopped and resumed the agents, when and why is in the audit log. Try it once before you need it.

---

## For an audit

- **Evidence**: every decision is signed. `GET /v1/evidence/{id}/verify` checks one; the public key is on **Identity & Keys**.
- **Audit log**: every change to agents, policies, members, keys and settings, with export as CSV or JSON.
- **Compliance**: rule packs for several regulations, with a report and an export. They help you to show what you do; they don't make a company compliant on their own.
