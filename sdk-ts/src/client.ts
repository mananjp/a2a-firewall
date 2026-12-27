/**
 * A2A Firewall TypeScript SDK — main client class.
 *
 * OpenTelemetry integration (optional):
 * Install @opentelemetry/api — SDK auto-creates CLIENT spans for each
 * firewall.inspect call with zero additional config.
 */

import type {
  FirewallConfig,
  FirewallResponse,
  SendOptions,
  InspectRequest,
  VerifyResult,
  DelegationToken,
  Violation,
} from './types.js';
import { FirewallBlockedError } from './types.js';
import {
  generateEd25519Keypair,
  signMessage,
  verifyEd25519,
  computeMessageHash,
  computeChainHash,
  sha256Hex,
  mintDelegationToken,
  attenuateToken,
  tokenToCompact,
  tokenFromCompact,
  verifyDelegationToken,
} from './crypto.js';

// Lazy-loaded OTel module — no-op when @opentelemetry/api is missing
let _otel: any;
try {
  _otel = require('@opentelemetry/api');
} catch { /* not installed */ }

export class A2AFirewall {
  private config: Required<Pick<FirewallConfig, 'timeoutMs' | 'failMode' | 'reviewPollIntervalMs' | 'reviewMaxWaitMs'>> & FirewallConfig;
  private ctx: Record<string, string | undefined> = {};
  private chainHash: string | null = null;
  private delegationToken: DelegationToken | null = null;
  private delegationChain: string[] = [];
  private _proxyUrl: string | null = null;
  private _caCertPath: string | null = null;

  constructor(config: FirewallConfig) {
    this.config = {
      ...config,
      workspaceId: config.workspaceId ?? '',
      agentId: config.agentId ?? '',
      timeoutMs: config.timeoutMs ?? 5000,
      failMode: config.failMode ?? 'closed',
      reviewPollIntervalMs: config.reviewPollIntervalMs ?? 2000,
      reviewMaxWaitMs: config.reviewMaxWaitMs ?? 60000,
    };

    // ── Transparent proxy auto-detection ──
    if (typeof process !== 'undefined' && process.env) {
      this._proxyUrl = process.env.A2A_PROXY_URL
        || process.env.HTTPS_PROXY
        || process.env.https_proxy
        || process.env.HTTP_PROXY
        || process.env.http_proxy
        || null;

      this._caCertPath = process.env.A2A_CA_CERT
        || process.env.NODE_EXTRA_CA_CERTS
        || process.env.SSL_CERT_FILE
        || null;

      if (this._proxyUrl) {
        console.log(`[A2A SDK] Transparent proxy detected at ${this._proxyUrl}`);
      }
      if (this._caCertPath) {
        console.log(`[A2A SDK] Using custom CA certificate: ${this._caCertPath}`);
      }
    }
  }

  /**
   * Whether a transparent proxy was auto-detected from the environment.
   */
  get proxyDetected(): boolean {
    return this._proxyUrl !== null;
  }

  // ---------------------------------------------------------------------------
  // Context management
  // ---------------------------------------------------------------------------

  setContext(opts: {
    taskId: string;
    rootTaskId: string;
    traceId?: string;
    spanId?: string;
    chainHash?: string;
    delegationToken?: string;
  }): void {
    this.ctx = {
      current_task_id: opts.taskId,
      root_task_id: opts.rootTaskId,
      trace_id: opts.traceId,
      span_id: opts.spanId,
    };
    if (opts.chainHash) this.chainHash = opts.chainHash;
    if (opts.delegationToken) this.delegationToken = tokenFromCompact(opts.delegationToken);
  }

  // ---------------------------------------------------------------------------
  // Signing
  // ---------------------------------------------------------------------------

  private signPayload(payload: Record<string, unknown>, receiverId: string): {
    messageHash: string;
    chainHash: string;
    signature: string;
    timestamp: number;
  } {
    const now = Date.now() / 1000;
    const messageHash = computeMessageHash(payload, this.config.agentId!, receiverId, now);
    const chainHash = computeChainHash(this.chainHash, messageHash);

    let signature = '';
    if (this.config.agentPrivateKey) {
      signature = signMessage(this.config.agentPrivateKey, messageHash);
    }

    this.chainHash = chainHash;
    return { messageHash, chainHash, signature, timestamp: now };
  }

  // ---------------------------------------------------------------------------
  // Delegation
  // ---------------------------------------------------------------------------

  createDelegationToken(
    rootKeyHex: string,
    receiverAgentId: string,
    opts?: { taskType?: string; maxRisk?: number },
  ): string {
    const caveats = [`receiver=${receiverAgentId}`];
    if (opts?.taskType) caveats.push(`task_type=${opts.taskType}`);
    if (opts?.maxRisk !== undefined) caveats.push(`max_risk=${opts.maxRisk}`);

    let token: DelegationToken;
    if (this.delegationToken) {
      token = attenuateToken(this.delegationToken, rootKeyHex, caveats);
    } else {
      token = mintDelegationToken(rootKeyHex, this.config.workspaceId!, this.config.agentId!, caveats);
    }

    this.delegationToken = token;
    this.delegationChain.push(receiverAgentId);
    return tokenToCompact(token);
  }

  // ---------------------------------------------------------------------------
  // Core send
  // ---------------------------------------------------------------------------

  async send(options: SendOptions): Promise<FirewallResponse> {
    const taskId = crypto.randomUUID();
    const { messageHash, signature, timestamp } = this.signPayload(options.payload, options.receiverAgentId);

    // Get public key from private key
    let senderPublicKey = '';
    if (this.config.agentPrivateKey) {
      // Derive public key — in real impl use nacl; simplified here
      senderPublicKey = ''; // populated by backend verification
    }

    const body: InspectRequest & Record<string, any> = {
      task_id: taskId,
      parent_task_id: options.parentTaskId || this.ctx.current_task_id,
      root_task_id: options.rootTaskId || this.ctx.root_task_id || taskId,
      receiver_agent_id: options.receiverAgentId,
      task_type: options.taskType,
      schema_version: options.schemaVersion ?? 'v1',
      resource_type: options.resourceType,
      resource_id: options.resourceId,
      action: options.action,
      payload: options.payload,
      declared_intent: options.declaredIntent,
      trace_id: this.ctx.trace_id,
      parent_span_id: this.ctx.span_id,
      sdk_version: '0.5.2-ts',
      depth: options.depth ?? 0,
      sender_signature: signature,
      message_hash: messageHash,
      timestamp,
      sender_public_key: senderPublicKey,
    };

    if (this.delegationToken) {
      body.delegation_token = tokenToCompact(this.delegationToken);
    }

    // ── OTel (auto when @opentelemetry/api installed) ──
    let span: any;
    if (_otel) {
      const tracer = _otel.trace.getTracer('a2a-firewall-sdk', '0.5.2');
      span = tracer.startSpan('firewall.inspect', {
        kind: _otel.SpanKind.CLIENT,
        attributes: { task_type: options.taskType, receiver_agent_id: options.receiverAgentId },
      });
      const sc = span.spanContext();
      if (_otel.trace.isSpanContextValid(sc)) {
        body.trace_id = sc.traceId;
        body.parent_span_id = sc.spanId;
      }
    }

    const requestBody = JSON.stringify(body);
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), this.config.timeoutMs);
    let answered = false;

    try {
      const res = await fetch(`${this.config.firewallUrl}/v1/firewall/inspect`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${this.config.agentApiKey}` },
        body: requestBody,
        signal: controller.signal,
      });
      answered = true;

      if (!res.ok) {
        if (span) span.setStatus({ code: 2, message: `HTTP ${res.status}` });
        // These say that the firewall can't check anything now. Every other status is about
        // this request, such as a wrong key, and must not go unnoticed.
        if (this.config.failMode === 'open' && (res.status === 429 || res.status >= 500)) {
          return this.passedUnchecked(taskId, `HTTP ${res.status}`);
        }
        const errBody = await res.text();
        throw new Error(`Firewall HTTP ${res.status}: ${errBody}`);
      }

      const data: any = await res.json();
      const fw: FirewallResponse = {
        taskId: data.task_id,
        decision: data.decision,
        allowed: data.allowed_to_proceed,
        riskScore: data.risk_score,
        violations: data.violations ?? [],
        reviewToken: data.review_token,
        blockReason: data.block_reason,
        latencyMs: data.latency_ms ?? 0,
        traceId: data.trace_id,
        evidenceId: data.evidence_id,
        logOnly: data.log_only,
      };

      if (span) {
        span.setAttribute('decision', data.decision);
        span.setAttribute('risk_score', data.risk_score);
        span.setStatus({ code: 1 });
      }

      if (fw.decision === 'review') { span?.end(); return this.waitForReview(fw); }

      if (!fw.allowed && (options.raiseOnBlock ?? true)) {
        if (span) span.setStatus({ code: 2, message: fw.blockReason ?? 'blocked' });
        throw new FirewallBlockedError(fw.taskId, fw.blockReason ?? 'unknown', fw.riskScore, fw.violations);
      }

      return fw;
    } catch (err: any) {
      if (span) { span.recordException(err); span.setStatus({ code: 2, message: err.message ?? String(err) }); }
      if (!answered || err.name === 'AbortError') { // no connection, or a timeout
        if (this.config.failMode === 'closed') throw new FirewallBlockedError(taskId, 'firewall_unreachable', 1.0, []);
        return this.passedUnchecked(taskId, err.message ?? String(err));
      }
      throw err;
    } finally {
      clearTimeout(timeout);
      span?.end();
    }
  }

  // ---------------------------------------------------------------------------
  // Review polling
  // ---------------------------------------------------------------------------

  /** The answer when the firewall can't check a message and failMode is 'open'. */
  private passedUnchecked(taskId: string, problem: string): FirewallResponse {
    console.warn(`[a2a-firewall] Message ${taskId} was not checked, because the firewall is unavailable (${problem})`);
    return { taskId, decision: 'allow', allowed: true, riskScore: 0.0, violations: [], latencyMs: -1 };
  }

  private async waitForReview(fw: FirewallResponse): Promise<FirewallResponse> {
    const deadline = Date.now() + this.config.reviewMaxWaitMs;
    while (Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, this.config.reviewPollIntervalMs));
      try {
        const res = await fetch(
          `${this.config.firewallUrl}/v1/review/${fw.reviewToken}/status`,
          { headers: { Authorization: `Bearer ${this.config.agentApiKey}` } },
        );
        const s: any = await res.json();
        if (s.status === 'approved') {
          fw.decision = 'allow';
          fw.allowed = true;
          return fw;
        }
        if (s.status === 'rejected') {
          fw.decision = 'block';
          fw.allowed = false;
          fw.blockReason = `Rejected: ${s.reviewer_notes ?? ''}`;
          return fw;
        }
      } catch {
        // transient errors during polling
      }
    }
    fw.decision = 'block';
    fw.allowed = false;
    fw.blockReason = 'review_timeout';
    return fw;
  }

  // ---------------------------------------------------------------------------
  // Verify incoming
  // ---------------------------------------------------------------------------

  verifyMessage(
    senderPublicKey: string,
    messageHash: string,
    signature: string,
    expectedParentChainHash?: string,
  ): VerifyResult {
    const sigValid = verifyEd25519(senderPublicKey, signature, messageHash);

    let chainValid = true;
    if (expectedParentChainHash && this.chainHash) {
      const expected = computeChainHash(expectedParentChainHash, messageHash);
      chainValid = expected === this.chainHash;
    }

    return { signatureValid: sigValid, chainValid, reason: sigValid && chainValid ? undefined : 'verification_failed' };
  }

  // ---------------------------------------------------------------------------
  // Utility
  // ---------------------------------------------------------------------------

  getDelegationChain(): string[] {
    return [...this.delegationChain];
  }

  getChainHash(): string | null {
    return this.chainHash;
  }

  // ---------------------------------------------------------------------------
  // Fabric Extensions (v0.4.0)
  // ---------------------------------------------------------------------------

  async inspectResponse(responseBody: unknown, context: string = 'tool_result', redactPii: boolean = true): Promise<any> {
    const res = await fetch(`${this.config.firewallUrl}/v1/firewall/inspect-response`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${this.config.agentApiKey}`,
      },
      body: JSON.stringify({ response_body: responseBody, context, redact_pii: redactPii }),
    });
    if (!res.ok) throw new Error(`inspectResponse failed with status ${res.status}`);
    return res.json();
  }

  async inspectMemory(chunk: string, redactPii: boolean = true): Promise<any> {
    const res = await fetch(`${this.config.firewallUrl}/v1/memory/inspect`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${this.config.agentApiKey}`,
      },
      body: JSON.stringify({ chunk, redact_pii: redactPii }),
    });
    if (!res.ok) throw new Error(`inspectMemory failed with status ${res.status}`);
    return res.json();
  }

  async storeMemory(chunk: string, metadata: Record<string, unknown> = {}, redactPii: boolean = true, persistOnlyIfClean: boolean = true): Promise<any> {
    const res = await fetch(`${this.config.firewallUrl}/v1/memory/store`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${this.config.agentApiKey}`,
      },
      body: JSON.stringify({ chunk, metadata, redact_pii: redactPii, persist_only_if_clean: persistOnlyIfClean }),
    });
    if (!res.ok) throw new Error(`storeMemory failed with status ${res.status}`);
    return res.json();
  }

  async searchMemory(query: string, topK: number = 5): Promise<any> {
    const res = await fetch(`${this.config.firewallUrl}/v1/memory/search`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${this.config.agentApiKey}`,
      },
      body: JSON.stringify({ query, top_k: topK }),
    });
    if (!res.ok) throw new Error(`searchMemory failed with status ${res.status}`);
    return res.json();
  }

  async inspectDlp(text: string, destination: string = 'internal', purpose?: string, tokenize: boolean = false): Promise<any> {
    const res = await fetch(`${this.config.firewallUrl}/v1/dlp/inspect`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${this.config.agentApiKey}`,
      },
      body: JSON.stringify({ text, destination, purpose, tokenize }),
    });
    if (!res.ok) throw new Error(`inspectDlp failed with status ${res.status}`);
    return res.json();
  }

  async tokenize(text: string, destination: string = 'external', entityType: string = 'pii'): Promise<any> {
    const res = await fetch(`${this.config.firewallUrl}/v1/dlp/tokenize`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${this.config.agentApiKey}`,
      },
      body: JSON.stringify({ text, destination, entity_type: entityType }),
    });
    if (!res.ok) throw new Error(`tokenize failed with status ${res.status}`);
    return res.json();
  }

  async detokenize(text: string, purpose: string): Promise<any> {
    const res = await fetch(`${this.config.firewallUrl}/v1/dlp/detokenize`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${this.config.agentApiKey}`,
      },
      body: JSON.stringify({ text, purpose }),
    });
    if (!res.ok) throw new Error(`detokenize failed with status ${res.status}`);
    return res.json();
  }

  async getEvidence(decisionId: string): Promise<any> {
    const res = await fetch(`${this.config.firewallUrl}/v1/evidence/${decisionId}`, {
      headers: { Authorization: `Bearer ${this.config.agentApiKey}` },
    });
    if (!res.ok) throw new Error(`getEvidence failed with status ${res.status}`);
    return res.json();
  }

  async verifyEvidence(decisionId: string): Promise<any> {
    const res = await fetch(`${this.config.firewallUrl}/v1/evidence/${decisionId}/verify`, {
      headers: { Authorization: `Bearer ${this.config.agentApiKey}` },
    });
    if (!res.ok) throw new Error(`verifyEvidence failed with status ${res.status}`);
    return res.json();
  }

  // ── STIX / TAXII 2.1 Threat Intelligence ──

  async getTaxiiDiscovery(): Promise<any> {
    const res = await fetch(`${this.config.firewallUrl}/v1/taxii/discovery`, {
      headers: { Authorization: `Bearer ${this.config.agentApiKey}` },
    });
    if (!res.ok) throw new Error(`getTaxiiDiscovery failed with status ${res.status}`);
    return res.json();
  }

  async getTaxiiApiRoot(): Promise<any> {
    const res = await fetch(`${this.config.firewallUrl}/v1/taxii/api-root`, {
      headers: { Authorization: `Bearer ${this.config.agentApiKey}` },
    });
    if (!res.ok) throw new Error(`getTaxiiApiRoot failed with status ${res.status}`);
    return res.json();
  }

  async listTaxiiCollections(): Promise<any[]> {
    const res = await fetch(`${this.config.firewallUrl}/v1/taxii/collections`, {
      headers: { Authorization: `Bearer ${this.config.agentApiKey}` },
    });
    if (!res.ok) throw new Error(`listTaxiiCollections failed with status ${res.status}`);
    const data = (await res.json()) as any;
    return Array.isArray(data?.collections) ? data.collections : [];
  }

  async getTaxiiCollection(collectionId: string): Promise<any> {
    const res = await fetch(`${this.config.firewallUrl}/v1/taxii/collections/${collectionId}`, {
      headers: { Authorization: `Bearer ${this.config.agentApiKey}` },
    });
    if (!res.ok) throw new Error(`getTaxiiCollection failed with status ${res.status}`);
    return res.json();
  }

  async getTaxiiObjects(
    collectionId: string,
    options?: { matchType?: string; addedAfter?: string; limit?: number },
  ): Promise<any> {
    const url = new URL(`${this.config.firewallUrl}/v1/taxii/collections/${collectionId}/objects`);
    if (options?.limit) url.searchParams.set('limit', String(options.limit));
    if (options?.matchType) url.searchParams.set('match[type]', options.matchType);
    if (options?.addedAfter) url.searchParams.set('added_after', options.addedAfter);

    const res = await fetch(url.toString(), {
      headers: { Authorization: `Bearer ${this.config.agentApiKey}` },
    });
    if (!res.ok) throw new Error(`getTaxiiObjects failed with status ${res.status}`);
    return res.json();
  }

  async addTaxiiObjects(collectionId: string, objects: any[]): Promise<any> {
    const res = await fetch(`${this.config.firewallUrl}/v1/taxii/collections/${collectionId}/objects`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${this.config.agentApiKey}`,
      },
      body: JSON.stringify({ objects }),
    });
    if (!res.ok) throw new Error(`addTaxiiObjects failed with status ${res.status}`);
    return res.json();
  }

  async exportStixViolations(limit: number = 50, severity?: string): Promise<any> {
    const url = new URL(`${this.config.firewallUrl}/v1/taxii/export/violations`);
    url.searchParams.set('limit', String(limit));
    if (severity) url.searchParams.set('severity', severity);

    const res = await fetch(url.toString(), {
      headers: { Authorization: `Bearer ${this.config.agentApiKey}` },
    });
    if (!res.ok) throw new Error(`exportStixViolations failed with status ${res.status}`);
    return res.json();
  }

  async exportStixIpsSignatures(): Promise<any> {
    const res = await fetch(`${this.config.firewallUrl}/v1/taxii/export/ips-signatures`, {
      headers: { Authorization: `Bearer ${this.config.agentApiKey}` },
    });
    if (!res.ok) throw new Error(`exportStixIpsSignatures failed with status ${res.status}`);
    return res.json();
  }

  async exportStixSocAlerts(limit: number = 50, severity?: string): Promise<any> {
    const url = new URL(`${this.config.firewallUrl}/v1/taxii/export/soc-alerts`);
    url.searchParams.set('limit', String(limit));
    if (severity) url.searchParams.set('severity', severity);

    const res = await fetch(url.toString(), {
      headers: { Authorization: `Bearer ${this.config.agentApiKey}` },
    });
    if (!res.ok) throw new Error(`exportStixSocAlerts failed with status ${res.status}`);
    return res.json();
  }

  async getThreatIntelStatus(): Promise<any> {
    const res = await fetch(`${this.config.firewallUrl}/v1/taxii/status`, {
      headers: { Authorization: `Bearer ${this.config.agentApiKey}` },
    });
    if (!res.ok) throw new Error(`getThreatIntelStatus failed with status ${res.status}`);
    return res.json();
  }

  static generateKeypair = generateEd25519Keypair;
}

