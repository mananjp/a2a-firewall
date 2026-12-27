import type {
  Agent,
  AgentDetails,
  AgentPermission,
  AgentWithKey,
  ApiKeyItem,
  FirewallResponse,
  Invite,
  LineageNode,
  LoginResponse,
  Me,
  PipelineStep,
  Policy,
  ReviewItem,
  StatsOverview,
  TaskDetail,
  TraceEvent,
  Violation,
  Workspace,
  TelemetryEvent,
  TelemetrySummary,
  DelegationChainEntry,
  DelegationToken,
  TaskSchema,
  EvidenceEnvelopeSummary,
  EvidenceVerifyResult,
  EvidenceReplayResult,
  MemoryEntryItem,
  MemoryInspectionLogItem,
  MemoryInspectResult,
  MemorySearchResult,
  WorkflowInstanceItem,
  WorkflowStateDetail,
  DlpRuleItem,
  DlpInspectResult,
  BillingConfig,
  BillingSubscriptionResponse,
  SubscribeResponse,
  TaxiiStatus,
  TaxiiCollection,
  ThreatFeed,
  StixBundle,
} from "./types";

const API_BASE = process.env.NEXT_PUBLIC_API_URL ?? "";

/** Sent when the server refuses a request because of who is asking. */
export const SIGN_IN_REFUSED = "sign-in-refused";

const KEY_STORAGE = "a2a_workspace_key";
const SESSION_STORAGE = "a2a_session_token";
const ACCOUNT_STORAGE = "a2a_account_info";
const ACTIVE_WORKSPACE_STORAGE = "a2a_active_workspace";

export function getApiKey(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem(KEY_STORAGE);
}

export function setApiKey(key: string): void {
  localStorage.setItem(KEY_STORAGE, key);
  window.dispatchEvent(new Event("apikey-change"));
}

export function clearApiKey(): void {
  localStorage.removeItem(KEY_STORAGE);
  window.dispatchEvent(new Event("apikey-change"));
}

export function getSessionToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem(SESSION_STORAGE);
}

export function setSessionToken(token: string): void {
  localStorage.setItem(SESSION_STORAGE, token);
  window.dispatchEvent(new Event("session-change"));
}

export function clearSessionToken(): void {
  localStorage.removeItem(SESSION_STORAGE);
  window.dispatchEvent(new Event("session-change"));
}

/** The workspace someone switched to, or null for the one they signed in to. */
export function getActiveWorkspace(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem(ACTIVE_WORKSPACE_STORAGE);
}

export function setActiveWorkspace(id: string): void {
  localStorage.setItem(ACTIVE_WORKSPACE_STORAGE, id);
}

export function getAccountInfo(): { id?: string; email?: string; tier?: string; full_name?: string } | null {
  if (typeof window === "undefined") return null;
  const raw = localStorage.getItem(ACCOUNT_STORAGE);
  try {
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export function setAccountInfo(account: {
  id?: string;
  email?: string;
  tier?: string;
  full_name?: string | null;
  avatar_url?: string | null;
}): void {
  localStorage.setItem(ACCOUNT_STORAGE, JSON.stringify(account));
  window.dispatchEvent(new Event("account-change"));
}

export function clearAuth(): void {
  clearApiKey();
  clearSessionToken();
  if (typeof window !== "undefined") {
    localStorage.removeItem(ACTIVE_WORKSPACE_STORAGE);
    localStorage.removeItem(ACCOUNT_STORAGE);
    window.dispatchEvent(new Event("account-change"));
  }
}

function authHeaders(): Record<string, string> {
  const apiKey = getApiKey();
  const sessionToken = getSessionToken();
  const workspaceId = getActiveWorkspace();

  // A workspace key only opens its own workspace, so after switching the
  // session is sent with the chosen workspace instead.
  if (sessionToken && workspaceId) {
    return {
      Authorization: `Bearer ${sessionToken}`,
      "X-Session-Token": sessionToken,
      "X-Workspace-Id": workspaceId,
    };
  }

  // Otherwise send both, so workspace endpoints and account endpoints each
  // find the credential they need.
  const headers: Record<string, string> = {};
  const bearer = apiKey ?? sessionToken;
  if (bearer) headers.Authorization = `Bearer ${bearer}`;
  if (apiKey) headers["X-Workspace-Key"] = apiKey;
  if (sessionToken) headers["X-Session-Token"] = sessionToken;
  return headers;
}

async function toApiError(res: Response): Promise<ApiError> {
  const errBody = await res.text();
  const isHtml = res.headers.get("Content-Type")?.includes("text/html");
  let message = (!isHtml && errBody) || res.statusText || `Request failed (${res.status})`;
  try {
    const parsed = JSON.parse(errBody);
    if (parsed.detail) {
      message = typeof parsed.detail === "string"
        ? parsed.detail
        : Array.isArray(parsed.detail)
          ? parsed.detail.map((d: { msg?: string; loc?: string[] }) => d.msg ?? JSON.stringify(d)).join("; ")
          : JSON.stringify(parsed.detail);
    } else if (typeof parsed.error?.message === "string") {
      message = parsed.error.message;
    }
  } catch {
    // not JSON, use raw text
  }
  return new ApiError(res.status, message);
}

async function request<T>(
  path: string,
  init: RequestInit = {},
  signal?: AbortSignal
): Promise<T> {
  const headers = new Headers({ ...authHeaders() });
  new Headers(init.headers).forEach((value, name) => headers.set(name, value));
  if (!headers.has("Content-Type") && init.body) {
    headers.set("Content-Type", "application/json");
  }
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers,
    signal,
  });
  if (res.status === 401) window.dispatchEvent(new Event(SIGN_IN_REFUSED));
  if (!res.ok) throw await toApiError(res);
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

/** Save a protected file. A plain link would not carry the sign-in, so it would be refused. */
async function download(path: string, filename: string): Promise<Headers> {
  const res = await fetch(`${API_BASE}${path}`, { headers: authHeaders() });
  if (!res.ok) throw await toApiError(res);
  const url = URL.createObjectURL(await res.blob());
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
  return res.headers;
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

function storeLogin(res: LoginResponse): LoginResponse {
  clearAuth(); // never mix this sign-in with the previous person's key or workspace
  // The key never expires, so it is not left behind in the browser
  if (res.session_token) setSessionToken(res.session_token);
  else if (res.api_key) setApiKey(res.api_key);
  if (res.account) setAccountInfo(res.account);
  return res;
}

/** Open the dashboard with a key instead of a personal sign-in. */
export function signInWithKey(key: string): void {
  clearAuth();
  setApiKey(key);
}

export const auth = {
  login: async (email: string, password?: string) =>
    storeLogin(
      await request<LoginResponse>("/v1/auth/login", {
        method: "POST",
        body: JSON.stringify({ email, password }),
      })
    ),
  register: async (body: { workspace_name: string; email: string; password: string }) =>
    storeLogin(
      await request<LoginResponse>("/v1/auth/register", {
        method: "POST",
        body: JSON.stringify(body),
      })
    ),
  /** First password for an account that has none. Returns whether the workspace key was replaced. */
  setPassword: async (new_password: string) => {
    const res = await request<{ message: string; api_key: string | null }>("/v1/auth/set-password", {
      method: "POST",
      body: JSON.stringify({ new_password }),
    });
    if (res.api_key && getApiKey()) setApiKey(res.api_key);
    return Boolean(res.api_key);
  },
  me: () => request<Me>("/v1/auth/me"),
  viewInvite: (token: string) =>
    request<Invite>("/v1/auth/invite", { method: "POST", body: JSON.stringify({ token }) }),
  acceptInvite: async (body: { token: string; password: string; full_name?: string }) =>
    storeLogin(
      await request<LoginResponse>("/v1/auth/invite/accept", {
        method: "POST",
        body: JSON.stringify(body),
      })
    ),
};

export const workspaces = {
  me: () => request<Workspace>("/v1/workspaces/me"),
  update: (body: {
    fail_mode?: "open" | "closed";
    groq_threshold?: number;
    block_threshold?: number;
    default_deny?: boolean;
    ips_mode?: string;
    enforcement?: "enforce" | "log_only";
    jurisdiction?: string;
    industry?: string;
    compliance_frameworks?: string[];
  }) =>
    request<Workspace>("/v1/workspaces/me", {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  /** The old key stops working at once. */
  replaceKey: async () => {
    const res = await request<{ api_key: string }>("/v1/workspaces/me/rotate-key", {
      method: "POST",
    });
    if (getApiKey()) setApiKey(res.api_key); // signed in with the key itself
    return res.api_key;
  },
};

export const apiKeys = {
  list: () => request<ApiKeyItem[]>("/v1/api-keys"),
  create: (body: { name: string; expires_in_days: number | null }) =>
    request<ApiKeyItem & { api_key: string }>("/v1/api-keys", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  revoke: (id: string) =>
    request<{ id: string; status: string }>(`/v1/api-keys/${id}`, { method: "DELETE" }),
};

export const agents = {
  list: () => request<Agent[]>("/v1/agents"),
  get: (id: string) => request<Agent>(`/v1/agents/${id}`),
  register: (
    body: { name: string; description?: string; capabilities?: string[] } & AgentDetails
  ) =>
    request<AgentWithKey>("/v1/agents", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  update: (id: string, details: AgentDetails) =>
    request<Agent>(`/v1/agents/${id}`, { method: "PATCH", body: JSON.stringify(details) }),
  stopAll: (reason: string) =>
    request<{ agents_stopped_at: string }>("/v1/agents/stop-all", {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),
  resumeAll: () =>
    request<{ agents_stopped_at: null }>("/v1/agents/resume-all", { method: "POST" }),
  suspend: (id: string) =>
    request<{ id: string; status: string }>(`/v1/agents/${id}/suspend`, {
      method: "POST",
    }),
  reactivate: (id: string) =>
    request<{ id: string; status: string }>(`/v1/agents/${id}/reactivate`, {
      method: "POST",
    }),
  rotateKey: (id: string) =>
    request<{ id: string; api_key: string }>(`/v1/agents/${id}/rotate-key`, {
      method: "POST",
    }),
  permissions: (agentId: string) =>
    request<AgentPermission[]>(`/v1/agents/${agentId}/permissions`),
  removePermission: (agentId: string, permissionId: string) =>
    request<{ deleted: string }>(`/v1/agents/${agentId}/permissions/${permissionId}`, {
      method: "DELETE",
    }),
  /** Replaces what was decided for the same receiver and task type before. */
  createPermission: (
    agentId: string,
    body: { receiver_id: string; task_type?: string; allowed?: boolean }
  ) =>
    request<Omit<AgentPermission, "receiver_name">>(`/v1/agents/${agentId}/permissions`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
};

export interface RecentTask {
  id: string;
  task_type: string;
  decision: string;
  /** Set in log-only mode: the message passed, but this is what would have happened. */
  would_decide?: "allow" | "block" | "review" | null;
  risk_score: number;
  decision_reason: string | null;
  total_latency_ms: number | null;
  groq_called: boolean;
  groq_injection_detected: boolean | null;
  depth: number;
  trace_id: string | null;
  created_at: string;
  steps?: PipelineStep[];
  violations?: Array<{
    layer: string;
    violation_type?: string;
    type?: string;
    severity?: string;
    details?: Record<string, unknown>;
  }>;
}

export const tasks = {
  recent: (limit = 20) =>
    request<RecentTask[]>(`/v1/tasks?limit=${limit}`),
  get: (taskId: string) => request<TaskDetail>(`/v1/tasks/${taskId}`),
  lineage: (taskId: string) =>
    request<LineageNode[]>(`/v1/tasks/${taskId}/lineage`),
  trace: (traceId: string) =>
    request<TraceEvent[]>(`/v1/tasks/by-trace/${traceId}`),
};

export const violations = {
  list: (severity?: string) => {
    const q = severity ? `?severity=${severity}` : "";
    return request<Violation[]>(`/v1/violations${q}`);
  },
  resolve: (id: string, notes?: string) =>
    request<{ resolved: boolean }>(`/v1/violations/${id}/resolve`, {
      method: "PATCH",
      body: JSON.stringify({ notes }),
    }),
};

export const review = {
  list: (status: "pending" | "decided" = "pending") =>
    request<ReviewItem[]>(`/v1/review?status=${status}&limit=20`),
  decide: (token: string, action: "approve" | "reject", notes?: string) =>
    request<{ status: string; decided_by: string }>(`/v1/review/${token}/decide`, {
      method: "POST",
      body: JSON.stringify({ action, notes }),
    }),
  status: (token: string) =>
    request<{ status: string }>(`/v1/review/${token}/status`),
};

export const policies = {
  list: () => request<Policy[]>("/v1/policies"),
  create: (body: Omit<Policy, "id">) =>
    request<Policy>("/v1/policies", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  delete: (id: string) =>
    request<{ deleted: string }>(`/v1/policies/${id}`, { method: "DELETE" }),
};

export const stats = {
  overview: () => request<StatsOverview>("/v1/stats/overview"),
  health: () => request<{ status: string; version: string }>("/health"),
};

export const firewall = {
  inspect: (body: Record<string, unknown>) =>
    request<FirewallResponse>("/v1/firewall/inspect", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  inspectResponse: (body: { response_body: unknown; context?: string; redact_pii?: boolean }) =>
    request<{
      agent_id: string;
      context?: string;
      decision: "allow" | "block" | "review";
      allowed_to_proceed: boolean;
      findings: Array<{
        type?: string;
        detector?: string;
        severity?: string;
        description?: string;
        span?: string;
      }>;
      redacted_body: unknown;
    }>("/v1/firewall/inspect-response", {
      method: "POST",
      body: JSON.stringify(body),
    }),
};

export interface DemoRunResponse extends FirewallResponse {
  demo_scenario: string;
  demo_label: string;
  demo_description: string;
  demo_payload: Record<string, unknown>;
}

export const demo = {
  bootstrap: () =>
    request<{ scenarios: Array<{ id: string; label: string; description: string }> }>(
      "/v1/demo/bootstrap"
    ),
  run: (scenario: string, prompt?: string) =>
    request<DemoRunResponse>("/v1/demo/run", {
      method: "POST",
      body: JSON.stringify({ scenario, prompt }),
    }),
  delegationBootstrap: () =>
    request<{
      scenarios: Array<{
        id: string;
        label: string;
        description: string;
        category: string;
      }>;
    }>("/v1/demo/delegation-bootstrap"),
  runDelegation: (scenario: string, useStatic = false) =>
    request<DelegationDemoResponse>("/v1/demo/run-delegation", {
      method: "POST",
      body: JSON.stringify({ scenario, use_static: useStatic }),
    }),
};

export interface DelegationDemoResponse extends FirewallResponse {
  demo_scenario: string;
  demo_label: string;
  demo_description: string;
  demo_payload: Record<string, unknown>;
  is_static?: boolean;
  pipeline_error?: string;
  root_task?: {
    task_id: string;
    decision: string;
    risk_score: number;
    trace_id: string;
  };
  delegation_metadata?: {
    root_token_caveats: string[];
    child_token_caveats: string[];
    delegation_depth: number;
    intent_declared: string | null;
    intent_drift_score: number | null;
    signature_valid: boolean;
    chain_hops: Array<{
      from: string;
      to: string;
      caveats_added: string[];
      valid: boolean;
    }>;
  };
}


export const simulation = {
  run: (steps: Array<{
    sender: string;
    receiver: string;
    task_type?: string;
    payload: Record<string, unknown>;
  }>) =>
    request<{
      steps: Array<{
        step: number;
        sender: string;
        receiver: string;
        task_type: string;
        task_id: string;
        decision: string;
        allowed_to_proceed: boolean;
        risk_score: number;
        violations: Array<{
          layer: string;
          violation_type: string;
          severity: string;
          details: Record<string, unknown>;
        }>;
        review_token: string | null;
        block_reason: string | null;
        latency_ms: number;
        trace_id: string;
      }>;
      total: number;
    }>("/v1/simulation/run", {
      method: "POST",
      body: JSON.stringify({ steps }),
    }),
  knowledge: () =>
    request<{
      agents: Record<
        string,
        {
          role: string;
          trust_tier: string;
          capabilities: string[];
          accessible_tools: string[];
          known_context: string[];
          strictly_prohibited: string[];
          signing_key: string;
        }
      >;
    }>("/v1/simulation/knowledge"),
};

export const telemetry = {
  events: (
    params?: {
      event_type?: string;
      sender_agent_id?: string;
      decision?: string;
      limit?: number;
    }
  ) => {
    const q = new URLSearchParams();
    if (params?.event_type) q.set("event_type", params.event_type);
    if (params?.sender_agent_id)
      q.set("sender_agent_id", params.sender_agent_id);
    if (params?.decision) q.set("decision", params.decision);
    if (params?.limit) q.set("limit", String(params.limit));
    const qs = q.toString();
    return request<TelemetryEvent[]>(
      `/v1/telemetry/events${qs ? `?${qs}` : ""}`
    );
  },
  summary: () => request<TelemetrySummary>("/v1/telemetry/summary"),
};

export const delegation = {
  chain: (taskId: string) =>
    request<{ task_id: string; chain: DelegationChainEntry[] }>(
      `/v1/delegation/chain/${taskId}`
    ),
  mint: (agentId: string, caveats?: string[]) =>
    request<{ token: DelegationToken; message: string }>(
      "/v1/delegation/mint",
      {
        method: "POST",
        body: JSON.stringify({ agent_id: agentId, initial_caveats: caveats }),
      }
    ),
  attenuate: (tokenCompact: string, newCaveats: string[]) =>
    request<{ token: DelegationToken; message: string }>(
      "/v1/delegation/attenuate",
      {
        method: "POST",
        body: JSON.stringify({ token_compact: tokenCompact, new_caveats: newCaveats }),
      }
    ),
  verify: (tokenCompact: string) =>
    request<{ valid: boolean; reason: string; caveats: string[]; parsed: Record<string, string> }>(
      "/v1/delegation/verify",
      {
        method: "POST",
        body: JSON.stringify({ token_compact: tokenCompact }),
      }
    ),
  checkCapability: (tokenCompact: string, required: string) =>
    request<{ granted: boolean; token_caveats: string[] }>(
      "/v1/delegation/check-capability",
      {
        method: "POST",
        body: JSON.stringify({ token_compact: tokenCompact, required }),
      }
    ),
};

export const identity = {
  workspaceIdentity: () =>
    request<{ workspace_id: string; root_public_key: string }>(
      "/v1/identity/workspace-identity"
    ),
};

export const schemas = {
  list: () => request<TaskSchema[]>("/v1/schemas"),
  create: (body: { task_type: string; json_schema: Record<string, unknown>; version?: string }) =>
    request<{ id: string; task_type: string; version: string }>("/v1/schemas", {
      method: "POST",
      body: JSON.stringify(body),
    }),
};

export interface AuditHop {
  id: string;
  task_id: string;
  sender_id: string;
  sender_name: string;
  receiver_id: string;
  receiver_name: string;
  delegation_depth: number;
  caveats: string[];
  signature_valid: boolean;
  chain_hash: string;
  created_at: string | null;
}

export type DelegationHop = AuditHop;

export interface TaskAuditChain {
  task_id: string;
  root_task_id: string;
  declared_intent: string | null;
  intent_drift_score: number | null;
  hops_count: number;
  hops: AuditHop[];
}

export interface AuditChainExport {
  workspace_id: string;
  count: number;
  events: Array<{
    timestamp: string;
    task_id: string;
    sender_id: string;
    sender_name: string;
    receiver_id: string;
    receiver_name: string;
    delegation_depth: number;
    caveats: string;
    signature_valid: boolean;
    chain_hash: string;
  }>;
}

export const audit = {
  taskChain: (taskId: string) =>
    request<TaskAuditChain>(`/v1/audit/tasks/${taskId}/delegation-chain`),
  listChains: (limit = 100, since?: string) => {
    const q = new URLSearchParams();
    q.set("limit", String(limit));
    if (since) q.set("since", since);
    return request<AuditChainExport>(`/v1/audit/delegation-chains?${q.toString()}`);
  },
  exportCsv: (limit = 1000) =>
    download(`/v1/audit/delegation-chains?format=csv&limit=${limit}`, "delegation-chains.csv"),
};

// ---------------------------------------------------------------------------
// Security Expansion: SOC Integration
// ---------------------------------------------------------------------------

import type {
  SOCAlert,
  SOCAlertSummary,
  IPSSignature,
  MITREMapping,
  ComplianceFramework,
  ComplianceRule,
  ComplianceReport,
  CVEResult,
  AgentVulnerability,
  InventoryComponent,
} from "./types";

export const soc = {
  alerts: (params?: { severity?: string; status?: string; limit?: number; offset?: number }) => {
    const q = new URLSearchParams();
    if (params?.severity) q.set("severity", params.severity);
    if (params?.status) q.set("status", params.status);
    if (params?.limit) q.set("limit", String(params.limit));
    if (params?.offset) q.set("offset", String(params.offset));
    const qs = q.toString();
    return request<{ total: number; offset: number; limit: number; alerts: SOCAlert[] }>(
      `/v1/soc/alerts${qs ? `?${qs}` : ""}`
    );
  },
  updateAlert: (alertId: string, body: { status?: string; assigned_analyst?: string }) =>
    request<{ id: string; severity: string; status: string; assigned_analyst: string | null; updated_at: string }>(
      `/v1/soc/alerts/${alertId}`,
      { method: "PATCH", body: JSON.stringify(body) }
    ),
  summary: () => request<SOCAlertSummary>("/v1/soc/alerts/summary"),
  mitreMapping: () => request<MITREMapping[]>("/v1/soc/mitre-mapping"),
};

// ---------------------------------------------------------------------------
// Security Expansion: CVE Lookup
// ---------------------------------------------------------------------------

export const cve = {
  lookup: (cveId: string) => request<CVEResult>(`/v1/cve/${cveId}`),
};

// ---------------------------------------------------------------------------
// Security Expansion: IDS/IPS
// ---------------------------------------------------------------------------

export const ips = {
  signatures: () => request<IPSSignature[]>("/v1/ips/signatures"),
  getMode: () =>
    request<{ ips_mode: string; modes_available: string[]; descriptions: Record<string, string> }>(
      "/v1/ips/mode"
    ),
  setMode: (mode: string) =>
    request<{ ips_mode: string }>("/v1/ips/mode", {
      method: "PATCH",
      body: JSON.stringify({ ips_mode: mode }),
    }),
  reinstateAgent: (agentId: string) =>
    request<{ id: string; name: string; status: string; message: string }>(
      `/v1/ips/agents/${agentId}/reinstate`,
      { method: "POST" }
    ),
  agentViolationCounts: (agentId: string) =>
    request<{
      agent_id: string;
      violation_count: number;
      critical_count: number;
      auto_suspend_threshold: number;
      window_seconds: number;
    }>(`/v1/ips/agents/${agentId}/violation-counts`),
};

// ---------------------------------------------------------------------------
// Security Expansion: Compliance
// ---------------------------------------------------------------------------

export const compliance = {
  frameworks: () =>
    request<{
      frameworks: Record<string, { rules_count: number; rule_names: string[] }>;
      jurisdiction_mapping: Record<string, string[]>;
      industry_mapping: Record<string, string[]>;
    }>("/v1/compliance/frameworks"),
  installed: () => request<ComplianceFramework[]>("/v1/compliance/installed"),
  apply: (framework: string) =>
    request<{ framework: string; installed: number; skipped: number; total_rules: number }>(
      "/v1/compliance/apply",
      { method: "POST", body: JSON.stringify({ framework }) }
    ),
  remove: (framework: string) =>
    request<{ framework: string; removed: number }>("/v1/compliance/remove", {
      method: "POST",
      body: JSON.stringify({ framework }),
    }),
  suggest: () =>
    request<{ jurisdiction: string | null; industry: string | null; suggested_frameworks: string[] }>(
      "/v1/compliance/suggest"
    ),
  rules: (framework?: string) => {
    const q = framework ? `?framework=${framework}` : "";
    return request<ComplianceRule[]>(`/v1/compliance/rules${q}`);
  },
  report: (framework: string, from?: string, to?: string) => {
    const q = new URLSearchParams();
    q.set("framework", framework);
    if (from) q.set("from", from);
    if (to) q.set("to", to);
    return request<ComplianceReport>(`/v1/compliance/report?${q.toString()}`);
  },
};

// ---------------------------------------------------------------------------
// Security Expansion: Agent Inventory & Vulnerabilities
// ---------------------------------------------------------------------------

export const agentSecurity = {
  getInventory: (agentId: string) =>
    request<{ agent_id: string; components: InventoryComponent[] }>(
      `/v1/agents/${agentId}/inventory`
    ),
  updateInventory: (
    agentId: string,
    components: Array<{ component_name: string; component_version: string; cpe_string?: string }>
  ) =>
    request<{ agent_id: string; components_registered: number }>(
      `/v1/agents/${agentId}/inventory`,
      { method: "POST", body: JSON.stringify({ components }) }
    ),
  scanVulnerabilities: (agentId: string) =>
    request<{
      agent_id: string;
      components_scanned: number;
      vulnerabilities_found: number;
      vulnerabilities: AgentVulnerability[];
    }>(`/v1/agents/${agentId}/vulnerabilities`),
};

// ---------------------------------------------------------------------------
// Spend Limits & Cost Governance
// ---------------------------------------------------------------------------

import type {
  WorkspaceSpendOverview,
  AgentSpendLimitItem,
  SpendLedgerItem,
  WorkspaceMemberItem,
  CustomRoleItem,
  EnterpriseAuditLogItem,
  DataRetentionPolicyItem,
  RetentionCandidates,
  IpAllowlistEntryItem,
  NetworkAccessRuleItem,
  SCIMTokenItem,
} from "./types";

export const spend = {
  overview: () => request<WorkspaceSpendOverview>("/v1/spend/overview"),
  updateWorkspace: (body: {
    monthly_budget_usd?: number;
    token_budget?: number;
    hard_limit_action?: string;
    alert_threshold_pct?: number;
    reset_day_of_month?: number;
  }) =>
    request<WorkspaceSpendOverview>("/v1/spend/workspace", {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  agents: () => request<AgentSpendLimitItem[]>("/v1/spend/agents"),
  updateAgent: (
    agentId: string,
    body: { monthly_budget_usd: number; token_budget: number; is_active?: boolean }
  ) =>
    request<AgentSpendLimitItem>(`/v1/spend/agents/${agentId}`, {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  ledger: (params?: { agent_id?: string; limit?: number }) => {
    const q = new URLSearchParams();
    if (params?.agent_id) q.set("agent_id", params.agent_id);
    if (params?.limit) q.set("limit", String(params.limit));
    const qs = q.toString();
    return request<{ workspace_id: string; count: number; transactions: SpendLedgerItem[] }>(
      `/v1/spend/ledger${qs ? `?${qs}` : ""}`
    );
  },
  exportCsvUrl: (limit = 500) => `${API_BASE}/v1/spend/ledger?format=csv&limit=${limit}`,
};

// ---------------------------------------------------------------------------
// RBAC & Workspace Members
// ---------------------------------------------------------------------------

export const rbac = {
  members: () => request<WorkspaceMemberItem[]>("/v1/rbac/members"),
  inviteMember: (body: { email: string; name: string; role: string; permissions?: string[] }) =>
    request<{ id: string; email: string; invite_token: string }>("/v1/rbac/members", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  /** A new invite link for someone who has not joined yet. The old one stops working. */
  renewInvite: (memberId: string) =>
    request<{ invite_token: string }>(`/v1/rbac/members/${memberId}/invite`, { method: "POST" }),
  updateMember: (
    memberId: string,
    body: { name?: string; role?: string; permissions?: string[]; is_active?: boolean }
  ) =>
    request<WorkspaceMemberItem>(`/v1/rbac/members/${memberId}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  removeMember: (memberId: string) =>
    request<{ status: string; removed_email: string }>(`/v1/rbac/members/${memberId}`, {
      method: "DELETE",
    }),
  roles: () =>
    request<{
      standard_roles: Record<string, { name: string; description: string; permissions: string[] }>;
      custom_roles: CustomRoleItem[];
    }>("/v1/rbac/roles"),
  createRole: (body: { name: string; description?: string; permissions: string[] }) =>
    request<CustomRoleItem>("/v1/rbac/roles", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  permissions: () =>
    request<{
      permissions: Record<string, string>;
      standard_roles: Record<string, { name: string; description: string; permissions: string[] }>;
    }>("/v1/rbac/permissions"),
};

// ---------------------------------------------------------------------------
// SCIM 2.0 Identity Provisioning
// ---------------------------------------------------------------------------

export const scim = {
  tokens: () => request<SCIMTokenItem[]>("/scim/v2/tokens"),
  generateToken: (name = "IdP SCIM Integration") =>
    request<{ id: string; name: string; token: string; scim_base_url: string; warning: string }>(
      "/scim/v2/tokens",
      { method: "POST", body: JSON.stringify({ name }) }
    ),
};

// ---------------------------------------------------------------------------
// Custom Data Retention Controls
// ---------------------------------------------------------------------------

export const retention = {
  getPolicy: () =>
    request<{
      workspace_id: string;
      policy: DataRetentionPolicyItem;
      minimum_compliance_floors: Record<string, number>;
      retention_candidates: RetentionCandidates;
    }>("/v1/retention/policy"),
  updatePolicy: (body: Partial<DataRetentionPolicyItem>) =>
    request<DataRetentionPolicyItem>("/v1/retention/policy", {
      method: "PUT",
      body: JSON.stringify(body),
    }),
  purge: (dryRun = true) =>
    request<{
      dry_run: boolean;
      workspace_id: string;
      purged_records: number;
      summary?: RetentionCandidates;
      breakdown?: Record<string, number>;
    }>("/v1/retention/purge", {
      method: "POST",
      body: JSON.stringify({ dry_run: dryRun }),
    }),
  stats: () =>
    request<{
      workspace_id: string;
      total_records: number;
      table_counts: Record<string, number>;
    }>("/v1/retention/stats"),
};

// ---------------------------------------------------------------------------
// Network Security & IP Allowlisting
// ---------------------------------------------------------------------------

export const network = {
  myIp: () => request<{ client_ip: string }>("/v1/network/my-ip"),
  ipAllowlist: () => request<IpAllowlistEntryItem[]>("/v1/network/ip-allowlist"),
  addIpAllowlist: (body: {
    cidr_or_ip: string;
    label: string;
    scope?: string;
    expires_at?: string | null;
  }) =>
    request<IpAllowlistEntryItem>("/v1/network/ip-allowlist", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  updateIpAllowlist: (
    id: string,
    body: { label?: string; scope?: string; is_enabled?: boolean; expires_at?: string | null }
  ) =>
    request<IpAllowlistEntryItem>(`/v1/network/ip-allowlist/${id}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  deleteIpAllowlist: (id: string) =>
    request<{ status: string; deleted_id: string }>(`/v1/network/ip-allowlist/${id}`, {
      method: "DELETE",
    }),
  /** Stops limiting who can open the dashboard. Limits on agents stay. */
  openDashboard: () =>
    request<{ status: string }>("/v1/network/open-dashboard", { method: "POST" }),
  rules: () => request<NetworkAccessRuleItem[]>("/v1/network/rules"),
  createRule: (body: {
    priority: number;
    name: string;
    description?: string;
    source_cidr: string;
    destination_agent_id?: string | null;
    action: "allow" | "deny";
    protocol?: string;
    port_range?: string | null;
  }) =>
    request<NetworkAccessRuleItem>("/v1/network/rules", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  deleteRule: (id: string) =>
    request<{ status: string; deleted_id: string }>(`/v1/network/rules/${id}`, {
      method: "DELETE",
    }),
  testPacket: (body: {
    client_ip: string;
    destination_agent_id?: string | null;
    protocol?: string;
    scope?: string;
  }) =>
    request<{
      client_ip: string;
      overall_allowed: boolean;
      ip_allowlist_evaluation: Record<string, unknown>;
      network_rules_evaluation: Record<string, unknown>;
    }>("/v1/network/test", {
      method: "POST",
      body: JSON.stringify(body),
    }),
};

// ---------------------------------------------------------------------------
// Extended Enterprise Audit
// ---------------------------------------------------------------------------

export interface AuditLogFilters {
  /** All actions of one kind, such as "agent". */
  category?: string;
  search?: string;
  from?: string;
  to?: string;
}

function auditQuery(filters: AuditLogFilters, extra: Record<string, string>): string {
  const given = Object.entries(filters).filter(([, value]) => value);
  return new URLSearchParams([...given, ...Object.entries(extra)]).toString();
}

export const enterpriseAudit = {
  logs: (filters: AuditLogFilters, limit = 100) =>
    request<{ workspace_id: string; total: number; count: number; logs: EnterpriseAuditLogItem[] }>(
      `/v1/audit/logs?${auditQuery(filters, { limit: String(limit) })}`
    ),
  /** Saves the newest entries that match. Returns how many match in total, if the server says. */
  exportCsv: async (filters: AuditLogFilters, limit: number) => {
    const query = auditQuery(filters, { format: "csv", limit: String(limit) });
    const headers = await download(`/v1/audit/logs/export?${query}`, "audit-log.csv");
    return Number(headers.get("X-Total-Count")) || null;
  },
};

// ---------------------------------------------------------------------------
// Extended Continuous Compliance
// ---------------------------------------------------------------------------

export const complianceExtended = {
  posture: () =>
    request<{
      workspace_id: string;
      /** null: no pack is installed */
      overall_compliance_score: number | null;
      installed_frameworks_count: number;
      frameworks: Record<
        string,
        {
          installed: boolean;
          score: number;
          controls_passing: number;
          controls_total: number;
          pass_rate_pct: number;
          unresolved_violations_count: number;
          total_violations_count: number;
          status: string;
        }
      >;
    }>("/v1/compliance/posture"),
  timeline: (days = 30) =>
    request<Array<{ date: string; blocked: number; critical: number }>>(
      `/v1/compliance/timeline?days=${days}`
    ),
  exportBundle: (framework = "RBI") =>
    request<Record<string, unknown>>(`/v1/compliance/export-bundle?framework=${framework}`),
};

// ---------------------------------------------------------------------------
// Agent Runtime Security Fabric (v1.2.0)
// ---------------------------------------------------------------------------

export const evidenceApi = {
  list: (limit = 50) =>
    request<EvidenceEnvelopeSummary[]>(`/v1/evidence?limit=${limit}`),
  get: (decisionId: string) =>
    request<EvidenceEnvelopeSummary>(`/v1/evidence/${decisionId}`),
  verify: (decisionId: string) =>
    request<EvidenceVerifyResult>(`/v1/evidence/${decisionId}/verify`),
  replay: (decisionId: string) =>
    request<EvidenceReplayResult>(`/v1/evidence/${decisionId}/replay`),
};

export const memoryApi = {
  entries: (limit = 50) =>
    request<MemoryEntryItem[]>(`/v1/memory/entries?limit=${limit}`),
  logs: (limit = 50) =>
    request<MemoryInspectionLogItem[]>(`/v1/memory/logs?limit=${limit}`),
  inspect: (chunk: string, redactPii = true) =>
    request<MemoryInspectResult>("/v1/memory/inspect", {
      method: "POST",
      body: JSON.stringify({ chunk, redact_pii: redactPii }),
    }),
  inspectQuery: (query: string) =>
    request<{ agent_id: string; blocked: boolean; action: string; findings: Array<{ type: string; severity: string; description: string }> }>(
      "/v1/memory/inspect-query",
      {
        method: "POST",
        body: JSON.stringify({ query }),
      }
    ),
  store: (chunk: string, metadata: Record<string, any> = {}, redactPii = true) =>
    request<{ persisted: boolean; deduped?: boolean; content_hash: string; action?: string; reason?: string }>(
      "/v1/memory/store",
      {
        method: "POST",
        body: JSON.stringify({ chunk, metadata, redact_pii: redactPii }),
      }
    ),
  search: (query: string, topK = 5) =>
    request<MemorySearchResult>("/v1/memory/search", {
      method: "POST",
      body: JSON.stringify({ query, top_k: topK }),
    }),
};

export const workflowsApi = {
  list: (limit = 50) =>
    request<WorkflowInstanceItem[]>(`/v1/workflows?limit=${limit}`),
  get: (rootTaskId: string) =>
    request<WorkflowStateDetail>(`/v1/workflows/${rootTaskId}`),
  quarantine: (rootTaskId: string) =>
    request<{ root_task_id: string; quarantined: boolean; message: string }>(
      `/v1/workflows/${rootTaskId}/quarantine`,
      { method: "POST" }
    ),
  release: (rootTaskId: string) =>
    request<{ root_task_id: string; quarantined: boolean; message: string }>(
      `/v1/workflows/${rootTaskId}/release`,
      { method: "POST" }
    ),
};

export const dlpApi = {
  getPolicy: () =>
    request<DlpRuleItem[]>("/v1/dlp/policy"),
  putPolicy: (rules: DlpRuleItem[]) =>
    request<DlpRuleItem[]>("/v1/dlp/policy", {
      method: "PUT",
      body: JSON.stringify(rules),
    }),
  inspect: (text: string, destination = "internal", purpose?: string, tokenize = false) =>
    request<DlpInspectResult>("/v1/dlp/inspect", {
      method: "POST",
      body: JSON.stringify({ text, destination, purpose, tokenize }),
    }),
  classify: (text: string, destination = "internal", purpose?: string) =>
    request<DlpInspectResult>("/v1/dlp/classify", {
      method: "POST",
      body: JSON.stringify({ text, destination, purpose }),
    }),
  tokenize: (text: string, destination = "external", entity_type = "pii") =>
    request<{ tokenized_text: string }>("/v1/dlp/tokenize", {
      method: "POST",
      body: JSON.stringify({ text, destination, entity_type }),
    }),
  detokenize: (text: string, purpose: string) =>
    request<{ text: string }>("/v1/dlp/detokenize", {
      method: "POST",
      body: JSON.stringify({ text, purpose }),
    }),
};

export const billing = {
  config: () => request<BillingConfig>("/v1/billing/config"),
  subscription: () => request<BillingSubscriptionResponse>("/v1/billing/subscription"),
  subscribe: (body: { plan_id?: string; tier?: string; interval?: string }) =>
    request<SubscribeResponse>("/v1/billing/subscribe", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  verify: (body: {
    razorpay_payment_id: string;
    razorpay_subscription_id?: string;
    razorpay_order_id?: string;
    razorpay_signature: string;
    tier?: string;
  }) =>
    request<{ status: string; tier: string }>("/v1/billing/verify", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  demoUpgrade: (tier: string) =>
    request<{ status: string; tier: string }>("/v1/billing/demo-upgrade", {
      method: "POST",
      body: JSON.stringify({ tier }),
    }),
  cancel: () =>
    request<{ status: string; subscription_status: string }>("/v1/billing/cancel", {
      method: "POST",
    }),
};

export const threatIntelApi = {
  getStatus: () => request<TaxiiStatus>("/v1/taxii/status"),
  getDiscovery: () => request<Record<string, any>>("/v1/taxii/discovery"),
  getApiRoot: () => request<Record<string, any>>("/v1/taxii/api-root"),
  getCollections: () => request<{ collections: TaxiiCollection[] }>("/v1/taxii/collections"),
  getCollection: (collectionId: string) =>
    request<TaxiiCollection>(`/v1/taxii/collections/${collectionId}`),
  getObjects: (collectionId: string, limit = 50, type?: string) => {
    let url = `/v1/taxii/collections/${collectionId}/objects?limit=${limit}`;
    if (type) url += `&match[type]=${encodeURIComponent(type)}`;
    return request<StixBundle>(url);
  },
  getFeeds: () => request<ThreatFeed[]>("/v1/taxii/feeds"),
  createFeed: (body: {
    name: string;
    taxii_url: string;
    api_root: string;
    collection_id: string;
    auth_type?: string;
    auth_credentials?: string;
    poll_interval_minutes?: number;
    enabled?: boolean;
  }) =>
    request<ThreatFeed>("/v1/taxii/feeds", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  pollFeed: (feedId: string) =>
    request<{ feed_id: string; objects_received: number; signatures_created: number; status: string }>(
      `/v1/taxii/feeds/${feedId}/poll`,
      { method: "POST" }
    ),
  updateFeed: (feedId: string, body: Partial<ThreatFeed>) =>
    request<ThreatFeed>(`/v1/taxii/feeds/${feedId}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    }),
  deleteFeed: (feedId: string) =>
    request<{ status: string; id: string }>(`/v1/taxii/feeds/${feedId}`, {
      method: "DELETE",
    }),
  exportViolations: (limit = 50, severity?: string) => {
    let url = `/v1/taxii/export/violations?limit=${limit}`;
    if (severity) url += `&severity=${severity}`;
    return request<StixBundle>(url);
  },
  exportIpsSignatures: () => request<StixBundle>("/v1/taxii/export/ips-signatures"),
  exportSocAlerts: (limit = 50, severity?: string) => {
    let url = `/v1/taxii/export/soc-alerts?limit=${limit}`;
    if (severity) url += `&severity=${severity}`;
    return request<StixBundle>(url);
  },
};

