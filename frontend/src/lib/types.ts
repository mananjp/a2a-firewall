export type Decision = "allow" | "block" | "review" | "error";
export type Severity = "low" | "medium" | "high" | "critical";
export type ViolationLayer = "schema" | "rule" | "semantic" | "policy";
export type AgentStatus = "active" | "suspended";
export type PolicyAction = "allow" | "block" | "review" | "flag";

export interface Workspace {
  id: string;
  name: string;
  admin_email: string;
  fail_mode: "open" | "closed";
  groq_threshold: number;
  block_threshold: number;
  default_deny: boolean;
  jurisdiction?: string | null;
  industry?: string | null;
  compliance_frameworks?: string[];
  ips_mode?: string;
  /** log_only: every message passes, and what would have been stopped is recorded. */
  enforcement?: "enforce" | "log_only";
  /** Set while someone has stopped all agents. */
  agents_stopped_at?: string | null;
  created_at: string;
  /** When the workspace key was made. Null if an older version gave it out at sign-in. */
  api_key_created_at?: string | null;
  /** What the signed-in person may do. An older server does not send it. */
  access?: {
    name: string;
    kind: "user" | "workspace_key" | "api_key";
    role: string;
    permissions: string[];
  };
}

/** The signed-in account and every workspace it can open. */
export interface Me {
  account: {
    id: string;
    email: string;
    full_name: string | null;
    tier: string;
    provider: string;
    has_password: boolean;
  };
  workspaces: Array<{ id: string; name: string; admin_email: string; role: string }>;
}

export interface Invite {
  workspace_name: string;
  email: string;
  name: string;
  role: string;
  has_account: boolean;
}

export type AgentAutonomy = "suggests" | "asks_first" | "acts_alone";

export interface AgentDetails {
  owner?: string | null;
  purpose?: string | null;
  autonomy?: AgentAutonomy | null;
}

export interface Agent extends AgentDetails {
  id: string;
  name: string;
  description?: string;
  status: AgentStatus;
  capabilities: string[];
  workspace_id?: string;
}

/** Whether one agent may send tasks of one type (null: any) to another. */
export interface AgentPermission {
  id: string;
  sender_id: string;
  receiver_id: string;
  receiver_name: string;
  task_type: string | null;
  allowed: boolean;
}

export interface AgentWithKey extends Agent {
  api_key: string;
}

export interface ApiKeyItem {
  id: string;
  name: string;
  /** The first and last characters, enough to recognise it. */
  key_prefix: string;
  created_at: string;
  created_by?: string | null;
  last_used_at?: string | null;
  expires_at?: string | null;
}

export interface Violation {
  id: string;
  task_id: string;
  layer: ViolationLayer;
  violation_type: string;
  severity: Severity;
  resolved: boolean;
  created_at: string;
}

export interface Policy {
  id: string;
  priority: number;
  name: string;
  action: PolicyAction;
  task_type?: string;
  description?: string;
}

export interface ReviewItem {
  id: string;
  task_id: string;
  review_token: string;
  expires_at: string;
  status: "pending" | "approved" | "rejected";
  trace_id: string | null;
  sender: string | null;
  receiver: string | null;
  task_type: string;
  risk_score: number;
  payload: unknown;
  decision_reason: string | null;
  /** The policy that asked for a review, if one did. */
  policy: string | null;
  /** What the checks found. An older server does not send it. */
  violations?: Array<{ type: string; severity: Severity }>;
  reviewer_notes: string | null;
  decided_by: string | null;
  decided_at: string | null;
}

export interface FirewallResponse {
  task_id: string;
  decision: Decision;
  allowed_to_proceed: boolean;
  risk_score: number;
  violations: Array<{
    layer: string;
    violation_type: string;
    severity: Severity;
    details: Record<string, unknown>;
  }>;
  review_token: string | null;
  block_reason: string | null;
  latency_ms: number;
  trace_id?: string;
}

/** What one check of the pipeline did with a message. A check that is missing did not run. */
export interface PipelineStep {
  check: string;
  /** null: not measured */
  duration_ms: number | null;
  found: boolean;
  attributes: Record<string, unknown>;
}

export interface TaskDetail {
  id: string;
  decision: Decision;
  would_decide?: Decision | null;
  decision_reason?: string | null;
  total_latency_ms?: number | null;
  steps?: PipelineStep[];
  risk_score: number;
  groq_rationale: string | null;
  groq_injection_detected: boolean | null;
  groq_hallucination_flags: unknown;
  depth: number;
  task_type: string;
  trace_id?: string;
  span_id?: string;
  violations: Array<{
    layer: string;
    type: string;
    severity: Severity;
    details: Record<string, unknown>;
  }>;
}

export interface LineageNode {
  id: string;
  parent_task_id: string | null;
  sender_id: string;
  receiver_id: string;
  task_type: string;
  decision: Decision;
  depth: number;
}

export interface TraceEvent {
  id: string;
  event_name: string;
  span_id: string;
  parent_span_id: string | null;
  duration_ms: number | null;
  task_id: string | null;
  attributes: Record<string, unknown>;
  created_at: string;
}

export interface StatsOverview {
  total_tasks: number;
  blocked: number;
  blocked_pct: number;
  /** Passed in log-only mode, but would have been blocked or held. */
  would_stop?: number;
  groq_calls_today: number;
  avg_latency_ms: number;
}

export interface LoginResponse {
  workspace_id: string;
  admin_email: string;
  /** Only for a workspace that was just made. */
  api_key: string | null;
  /** The workspace key came from an older version and had to be replaced. */
  key_replaced?: boolean;
  session_token?: string;
  account?: {
    id: string;
    email: string;
    full_name?: string | null;
    avatar_url?: string | null;
    tier: string;
  };
  warning?: string;
  message?: string;
}

export interface BillingPlanInfo {
  id: string;
  name: string;
  interval: "monthly" | "annual";
  amount: number;
  formatted: string;
  plan_id: string;
}

export interface BillingConfig {
  demo_billing_enabled?: boolean;
  razorpay_key_id: string;
  currency: string;
  plans: Record<string, BillingPlanInfo>;
}

export interface BillingSubscriptionDetail {
  id?: string;
  razorpay_subscription_id?: string;
  plan_id?: string;
  tier: string;
  status: string;
  cancel_at_period_end?: boolean;
}

export interface BillingSubscriptionResponse {
  tier: string;
  subscription: BillingSubscriptionDetail | null;
}

export interface SubscribeResponse {
  subscription_id?: string;
  order_id?: string;
  amount?: number;
  short_url?: string;
  status: string;
  razorpay_key_id?: string | null;
  tier?: string;
  message?: string;
  is_simulated?: boolean;
}

export interface DelegationToken {
  location: string;
  identifier: string;
  caveats: string[];
  signature: string;
}

export interface DelegationChainEntry {
  depth: number;
  sender: string;
  receiver: string;
  caveats: string[];
  signature_valid: boolean;
  chain_hash: string;
  created_at: string | null;
}

export interface TelemetryEvent {
  event_id: string;
  event_type: string;
  timestamp: string;
  workspace_id: string;
  sender_agent_id: string | null;
  receiver_agent_id: string | null;
  task_type: string | null;
  decision: string | null;
  risk_score: number;
  violations: Array<Record<string, unknown>>;
  delegation_chain: string[];
  delegation_depth: number;
  message_hash: string | null;
  chain_hash: string | null;
  signature_valid: boolean | null;
  latency_ms: number;
  groq_called: boolean;
  created_at: string;
}

export interface TelemetrySummary {
  total_events: number;
  events_by_type: Record<string, number>;
  events_by_decision: Record<string, number>;
  avg_risk_score: number;
  identity_failures: number;
  scope_violations: number;
}

export interface TaskSchema {
  id: string;
  task_type: string;
  version: string;
  is_active: boolean;
  created_at: string;
}

export interface SimulationStep {
  sender: string;
  receiver: string;
  task_type: string;
  payload: Record<string, unknown>;
}

export interface SimulationResult {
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
}

// ---------------------------------------------------------------------------
// Security Expansion types
// ---------------------------------------------------------------------------

export interface SOCAlert {
  id: string;
  workspace_id: string;
  source_violation_id: string | null;
  task_id: string | null;
  severity: "P1" | "P2" | "P3" | "P4";
  status: "new" | "acknowledged" | "investigating" | "resolved" | "false_positive";
  assigned_analyst: string | null;
  mitre_technique: string | null;
  chain_hash: string | null;
  title: string;
  description: string | null;
  details: Record<string, unknown>;
  created_at: string | null;
  updated_at: string | null;
}

export interface SOCAlertSummary {
  total: number;
  new: number;
  p1_open: number;
  by_severity: Record<string, number>;
  by_status: Record<string, number>;
}

export interface IPSSignature {
  id: string;
  category: string;
  description: string;
  severity: string;
  action: string;
  enabled: boolean;
  hit_count: number;
  pattern: string;
  mitre_technique: string;
}

export interface MITREMapping {
  rule_type: string;
  mitre_technique_id: string;
  mitre_technique_name: string | null;
  mitre_tactic: string | null;
}

export interface ComplianceFramework {
  framework: string;
  version: string;
  rules_count: number;
  is_active: boolean;
  installed_at: string | null;
}

export interface ComplianceRule {
  id: string;
  name: string;
  description: string | null;
  priority: number;
  action: string;
  block_reason: string | null;
  framework_tag: string | null;
  is_active: boolean;
}

export interface ComplianceReport {
  framework: string;
  workspace_id: string;
  period: { from: string | null; to: string | null };
  summary: {
    total_framework_violations: number;
    total_all_violations: number;
    total_soc_alerts: number;
  };
  violations_by_type: Record<string, number>;
  violations_by_severity: Record<string, number>;
  compliance_status: string;
}

export interface CVEResult {
  cve_id: string;
  cvss_score: number;
  severity: string;
  vector_string: string;
  published_date: string;
  description: string;
  found: boolean;
}

export interface AgentVulnerability {
  component: string;
  version: string;
  cve_id: string;
  cvss_score: number;
  severity: string;
  vector_string: string;
  description: string;
  published_date: string;
}

export interface InventoryComponent {
  id: string;
  component_name: string;
  component_version: string;
  cpe_string: string | null;
  last_scanned_at: string | null;
}

// ---------------------------------------------------------------------------
// Spend Limits & Cost Governance
// ---------------------------------------------------------------------------

export interface WorkspaceSpendOverview {
  workspace_id: string;
  monthly_budget_usd: number;
  current_spend_usd: number;
  spend_percentage: number;
  token_budget: number;
  current_tokens: number;
  token_percentage: number;
  hard_limit_action: "block" | "warn";
  alert_threshold_pct: number;
  alert_triggered: boolean;
  pricing_rates_per_million: Record<string, number>;
  top_spending_agents: Array<{
    agent_id: string;
    agent_name: string;
    current_spend_usd: number;
    monthly_budget_usd: number;
    current_tokens: number;
    token_budget: number;
    is_active: boolean;
    spend_pct: number;
  }>;
  last_reset_at: string | null;
}

export interface AgentSpendLimitItem {
  agent_id: string;
  agent_name: string;
  status: string;
  monthly_budget_usd: number;
  token_budget: number;
  current_spend_usd: number;
  current_tokens: number;
  is_active: boolean;
  has_custom_limit: boolean;
}

export interface SpendLedgerItem {
  id: string;
  task_id: string | null;
  agent_id: string | null;
  agent_name: string;
  tokens_used: number;
  cost_usd: number;
  model_name: string;
  operation: string;
  created_at: string | null;
}

// ---------------------------------------------------------------------------
// RBAC & Organization Members
// ---------------------------------------------------------------------------

export interface WorkspaceMemberItem {
  id: string;
  email: string;
  name: string;
  role: string;
  permissions: string[];
  effective_permissions: string[];
  is_active: boolean;
  is_owner: boolean;
  status: "joined" | "invited" | "not_joined";
  scim_external_id: string | null;
  created_at: string | null;
}

export interface CustomRoleItem {
  id: string;
  name: string;
  description: string | null;
  permissions: string[];
  created_at: string | null;
}

// ---------------------------------------------------------------------------
// Enterprise Audit Trail
// ---------------------------------------------------------------------------

export interface EnterpriseAuditLogItem {
  id: string;
  actor_id: string | null;
  actor_email: string;
  actor_type: string;
  action: string;
  entity_type: string;
  entity_id: string | null;
  description: string | null;
  diff: Record<string, unknown>;
  ip_address: string | null;
  status: string;
  created_at: string | null;
}

// ---------------------------------------------------------------------------
// Data Retention & Privacy Controls
// ---------------------------------------------------------------------------

export interface DataRetentionPolicyItem {
  task_payload_days: number;
  telemetry_days: number;
  violations_days: number;
  soc_alerts_days: number;
  audit_log_days: number;
  auto_purge_enabled: boolean;
  scrub_pii_after_days: number;
  last_purged_at: string | null;
}

export interface RetentionCandidates {
  cutoffs: Record<string, string>;
  candidates: {
    expired_tasks: number;
    expired_telemetry: number;
    expired_violations: number;
    expired_soc_alerts: number;
    expired_audit_logs: number;
    pii_scrub_eligible_tasks: number;
  };
  total_records_eligible: number;
}

// ---------------------------------------------------------------------------
// Network Access & IP Allowlisting
// ---------------------------------------------------------------------------

export interface IpAllowlistEntryItem {
  id: string;
  cidr_or_ip: string;
  label: string;
  scope: string;
  is_enabled: boolean;
  is_expired: boolean;
  expires_at: string | null;
  created_by: string | null;
  created_at: string | null;
}

export interface NetworkAccessRuleItem {
  id: string;
  priority: number;
  name: string;
  description: string | null;
  source_cidr: string;
  destination_agent_id: string | null;
  destination_agent_name?: string;
  action: "allow" | "deny";
  protocol: string;
  port_range: string | null;
  is_active: boolean;
  created_at: string | null;
}

// ---------------------------------------------------------------------------
// SCIM Provisioning
// ---------------------------------------------------------------------------

export interface SCIMTokenItem {
  id: string;
  name: string;
  last_used_at: string | null;
  created_at: string | null;
}

// ---------------------------------------------------------------------------
// Agent Runtime Security Fabric (v1.2.0)
// ---------------------------------------------------------------------------

// Evidence Envelopes
export interface EvidenceEnvelopeSummary {
  decision_id: string;
  task_id: string;
  final_action: string;
  risk_score: number;
  envelope_version: string;
  signature: string;
  signer_public_key: string;
  envelope: Record<string, any>;
  created_at?: string | null;
}

export interface EvidenceVerifyResult {
  decision_id: string;
  checks: Record<string, boolean>;
  valid: boolean;
}

export interface EvidenceReplayResult {
  decision_id: string;
  replay: Record<string, boolean>;
}

// Memory / RAG Firewall
export interface MemoryEntryItem {
  id: string;
  content: string;
  content_hash: string;
  source_agent_id?: string | null;
  metadata?: Record<string, any>;
  created_at?: string | null;
}

export interface MemoryInspectionLogItem {
  id: string;
  content_hash: string;
  action: string;
  blocked: boolean;
  findings: Array<{
    finding_type?: string;
    type?: string;
    severity?: string;
    description?: string;
  }>;
  created_at?: string | null;
}

export interface MemoryInspectResult {
  agent_id: string;
  inspection: {
    action: string;
    blocked: boolean;
    content_hash: string;
    findings: Array<{
      finding_type: string;
      severity: string;
      description: string;
    }>;
    redacted_chunk?: string;
  };
  store_policy: {
    persist: boolean;
    reason: string;
    content_hash: string;
  };
}

export interface MemorySearchResult {
  blocked: boolean;
  query_action: string;
  result_count: number;
  results: Array<{
    entry_id: string;
    content: string;
    content_hash: string;
    score: number;
    metadata?: Record<string, any>;
  }>;
}

// Multi-Agent Workflows
export interface WorkflowAnomaly {
  anomaly_type: string;
  severity: string;
  description: string;
  details?: Record<string, unknown>;
}

export interface WorkflowInstanceItem {
  id: string;
  root_task_id: string;
  node_count: number;
  depth: number;
  cumulative_risk: number;
  cumulative_exposure: number;
  distinct_agents: number;
  anomalies: WorkflowAnomaly[];
  quarantined: boolean;
  created_at?: string | null;
  updated_at?: string | null;
}

export interface WorkflowNodeItem {
  task_id: string;
  parent_task_id?: string | null;
  /** Canonical actor for the node (the delegating agent). */
  agent_id: string;
  sender_agent_id: string;
  receiver_agent_id: string;
  depth: number;
  risk_score: number;
  decision: string | null;
  resource_type?: string | null;
  action?: string | null;
  task_type?: string | null;
  capabilities?: string[];
}

export interface WorkflowStateDetail {
  state: {
    root_task_id: string;
    node_count: number;
    depth: number;
    cumulative_risk: number;
    cumulative_exposure: number;
    distinct_agents: number;
    distinct_tasks: number;
    anomalies: WorkflowAnomaly[];
    quarantined: boolean;
  };
  nodes: WorkflowNodeItem[];
}

// Lineage-Aware DLP
export interface DlpRuleItem {
  data_class: "financial" | "identity" | "health" | "contact" | "sensitive";
  destination: string;
  action: "allow" | "redact" | "tokenize" | "hash" | "block";
  allowed_purposes?: string[] | null;
  enabled: boolean;
}

export interface DlpFindingItem {
  pattern_type: string;
  matched_text: string;
  confidence: number;
  framework_tags: string[];
  data_class?: string;
  span?: [number, number];
}

export interface DlpInspectResult {
  action: string;
  blocked: boolean;
  transformed_text?: string | null;
  derived: boolean;
  source_digest?: string | null;
  findings: DlpFindingItem[];
}

// ── STIX / TAXII 2.1 Threat Intelligence ──
export interface TaxiiStatus {
  taxii_version: string;
  stix_version: string;
  collections: number;
  total_stix_objects: number;
  feeds: {
    total: number;
    enabled: number;
    last_poll_status: Record<string, string>;
  };
  ips_integration: {
    total_signatures: number;
    external_signatures: number;
    builtin_signatures: number;
  };
}

export interface TaxiiCollection {
  id: string;
  title: string;
  description: string;
  can_read: boolean;
  can_write: boolean;
  media_types: string[];
}

export interface ThreatFeed {
  id: string;
  name: string;
  taxii_url: string;
  api_root: string;
  collection_id: string;
  auth_type: string;
  poll_interval_minutes: number;
  enabled: boolean;
  last_polled_at: string | null;
  last_poll_status: string | null;
  objects_received: number;
  created_at: string;
}

export interface StixBundle {
  type: "bundle";
  id: string;
  objects: Array<Record<string, any>>;
}




