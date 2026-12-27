# Enterprise Onboarding & Architecture Guide — A2A Firewall

Welcome to **A2A Firewall**, the zero-trust inter-agent security and governance mesh. This guide walks security engineering, platform, and AI development teams through onboarding enterprise agent fleets into the A2A mesh.

---

## 🏛️ System Topology

A2A Firewall operates as a centralized governance control plane and distributed edge enforcement mesh:

```
                                ╔══════════════════════════════════════════╗
                                ║    A2A SECURITY CONTROL PLANE (Next.js)  ║
                                ║  • Multi-Tenant RBAC & SCIM 2.0 Identity ║
                                ║  • Live SOC Alert & Review Queue         ║
                                ║  • Compliance Posture (RBI/DPDP/HIPAA)   ║
                                ║  • Central Token Spend & Ledger Records  ║
                                ╚══════════════════════════════════════════╝
                                                     ▲
                                                     │ Telemetry / Approvals
                                                     ▼
    ┌─────────────────────────────────────────────────────────────────────────────────────────────┐
    │                            A2A DISTRIBUTED INTERCEPTION TIERS                               │
    │                                                                                             │
    │  [Tier A: Container Sidecars]       [Tier B: Kernel eBPF Filters]     [MCP Tool Gateways]   │
    │  • docker-compose / k8s pods        • Linux cgroup/connect4 filter     • stdio / SSE bridge │
    │  • Zero agent code changes          • Impossible to bypass socket drop • Claude / Cursor    │
    └─────────────────────────────────────────────────────────────────────────────────────────────┘
                                                     ▲
                                                     │ Intercept
                                                     ▼
                                      ┌─────────────────────────────┐
                                      │    AUTONOMOUS AI AGENTS     │
                                      │ LangGraph • CrewAI • AutoGen│
                                      └─────────────────────────────┘
```

---

## 🚀 5-Step Enterprise Onboarding

### Step 1: Identity & SCIM 2.0 Integration
Connect your enterprise Identity Provider (**Okta**, **Microsoft Entra ID / Azure AD**, or **OneLogin**) to automatically sync users, SOC analysts, and security admins:

1. Navigate to **Dashboard &rarr; SCIM Integration** (`/dashboard/scim`).
2. Generate an encrypted SCIM OAuth Bearer Token.
3. Configure the SCIM Base URL (`https://your-firewall-domain.com/scim/v2`) and Bearer Token in your IdP application settings.
4. Verify user synchronization under **Dashboard &rarr; Access & RBAC** (`/dashboard/rbac`).
5. Single sign-on is not available yet, so synced people join with an invite link. Click the link icon next to their name and send it to them. Removing them in your identity provider ends their access at once.

---

### Step 2: Register Agents & Provision Ed25519 Keys
Every autonomous agent requires a cryptographic identity within its workspace:

1. Under **Dashboard &rarr; Agents**, click **Register New Agent**.
2. Generate an Ed25519 keypair:
   ```python
   from a2a_firewall import A2AFirewall
   keypair = A2AFirewall.generate_keypair()
   print("Public Key:", keypair["public_key"])
   print("Private Key:", keypair["private_key"])
   ```
3. Store the `private_key` securely in your secret manager (HashiCorp Vault, AWS Secrets Manager, or Kubernetes Secrets).
4. Register the `public_key` with A2A Firewall to enable non-repudiable multi-hop message signing.

---

### Step 3: Configure Role-Based Access Control (RBAC) & Capabilities
**People** get a role. Under **Dashboard &rarr; Access & RBAC**, click **Invite Member**, choose the role, and send them the link it creates. The link works once and expires after 7 days.

| Role | What they can do |
| :--- | :--- |
| `viewer` | See the dashboard. Cannot open held messages or change anything. |
| `developer` | Register agents and run simulations. |
| `auditor` | Read and export logs, and see held messages. Cannot change anything. |
| `soc_analyst` | Handle alerts, and approve or reject held messages. |
| `security_admin` | All of the above, plus policies, network rules, retention and compliance. |
| `admin` | Everything except billing, which belongs to the workspace owner. |

The workspace key and API keys have full access, whatever the role of the person using them. Give them only to services that need them.

**Agents** get the minimum capabilities they need:

| Agent Persona | Recommended Role | Permitted Capabilities |
| :--- | :--- | :--- |
| **Supervisor / Planner** | `agent_coordinator` | `task:dispatch`, `delegation:mint`, `tool:read` |
| **Research Worker** | `worker_read_only` | `tool:search`, `db:select` |
| **Execution Worker** | `worker_restricted` | `tool:write_sandbox`, `api:post_internal` |

---

### Step 4: Set Monthly Spend Limits & Token Quotas
Prevent runaway agent loops and unexpected LLM billing spikes:

1. Navigate to **Dashboard &rarr; Spend Limits** (`/dashboard/spend`).
2. Set workspace-wide and per-agent monthly dollar budgets (e.g. `$500.00 / month`).
3. Select enforcement action:
   - **`block`**: Instantly returns `403 SPEND_LIMIT_EXCEEDED` on quota breach.
   - **`warn`**: Generates high-priority SOC alert while keeping service online.

---

### Step 5: Recommended 3-Phase Rollout Strategy

To onboard production fleets without breaking existing agent workflows, follow this gradual enablement strategy:

```
  PHASE 1: MONITOR & LEARN (Week 1)
  • Deploy A2A in "Fail-Open" mode with audit logging.
  • Gather baseline traffic, token consumption, and edge-case patterns.
  • Fine-tune regex rules and false-positive thresholds.
       │
       ▼
  PHASE 2: HUMAN-IN-THE-LOOP REVIEW (Week 2)
  • Enable "Review Mode" for medium-risk traffic (0.5 <= Risk <= 0.8).
  • Flagged requests route to SOC Review Queue for 1-click analyst approval.
  • Train analysts on honeypot canary alerts and delegation lineage graphs.
       │
       ▼
  PHASE 3: FULL ZERO-TRUST ENFORCEMENT (Week 3+)
  • Enable "Fail-Closed" mode.
  • Deterministic gates block prompt injections and SQLi in < 1ms.
  • Macaroon caveat attenuation prevents privilege amplification across all hops.
```

---

## 🔍 Continuous Auditing & Regulatory Evidence Bundles

When preparing for SOC 2 Type II, ISO 27001, RBI, DPDP, HIPAA, or PCI-DSS audits:

1. Navigate to **Dashboard &rarr; Compliance Posture** (`/dashboard/compliance`).
2. Review the live readiness score across all 6 compliance frameworks.
3. Click **Export Audit Evidence Bundle** to download pre-compiled JSON/CSV reports containing:
   - Cryptographic Ed25519 hash chains
   - Policy change histories with admin user attribution
   - PII redaction verification records
   - Data retention purge proof certificates

---

## 🆘 Support & Resources

- **GitHub Repository**: [github.com/mananjp/a2a-firewall](https://github.com/mananjp/a2a-firewall)
- **Deployment Guide**: [docs/deployment-guide.md](deployment-guide.md)
- **Framework Integrations**: [LangGraph](integrations/langgraph.md) · [CrewAI](integrations/crewai.md) · [AutoGen](integrations/autogen.md) · [MCP](integrations/mcp.md)
