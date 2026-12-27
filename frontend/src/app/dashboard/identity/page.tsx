"use client";

import { useState, useCallback, useEffect } from "react";
import { identity, delegation, agents } from "@/lib/api";
import { usePolling } from "@/hooks/use-polling";
import { LoadError } from "@/components/ui/load-error";
import type { Agent, DelegationToken } from "@/lib/types";
import { PageHeader } from "@/components/layout/page-header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { CardSkeleton } from "@/components/ui/skeleton";
import {
  KeyRound,
  ShieldCheck,
  Link2,
  Loader2,
  Plus,
  Fingerprint,
  Copy,
  CheckCircle2,
  Lock,
} from "lucide-react";

export default function IdentityPage() {
  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Layer 2 Cryptography"
        title="Agent Identity & Macaroon Delegation"
        description="Agents can sign their messages, and pass on limited permissions with delegation tokens."
      />
      <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
        <WorkspaceIdentityCard />
        <AgentIdentityCard />
        <DelegationMinter />
        <DelegationVerifier />
      </div>
    </div>
  );
}

function WorkspaceIdentityCard() {
  const { data, loading, error } = usePolling<{ workspace_id: string; root_public_key: string }>(
    useCallback((_signal) => identity.workspaceIdentity(), []),
    30000
  );

  return (
    <div className="material-panel rounded-xl p-5 space-y-4">
      <div className="flex items-center gap-2 pb-3 border-b border-hairline">
        <div className="flex h-7 w-7 items-center justify-center rounded-md bg-accent-soft text-accent">
          <KeyRound size={15} />
        </div>
        <div className="flex items-center justify-between flex-1">
          <div>
            <h3 className="text-[14px] font-semibold text-ink-primary">Workspace Root Identity</h3>
            <span className="text-[11px] text-ink-muted">Ed25519 Root Trust Anchor</span>
          </div>
          {loading && data && <Loader2 size={14} className="text-accent animate-spin" />}
        </div>
      </div>

      <p className="text-[12px] text-ink-secondary leading-relaxed">
        The workspace signs the evidence of its decisions and the identity cards of its agents with
        this key. Anyone with the public key can check them.
      </p>
      <LoadError error={error} />
      {loading && !data && <CardSkeleton lines={2} hasHeader={false} />}
      {data && (
        <div className="space-y-3">
          <div>
            <div className="eyebrow mb-1">Workspace ID</div>
            <div className="font-mono text-[12px] text-ink-primary bg-surface-sunken p-2.5 rounded-lg border border-hairline break-all">
              {data.workspace_id}
            </div>
          </div>
          <div>
            <div className="eyebrow mb-1">Root Public Key (Ed25519)</div>
            <div className="font-mono text-[11px] text-allow bg-surface-sunken p-2.5 rounded-lg border border-hairline break-all leading-relaxed">
              {data.root_public_key}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

const REGISTER_KEY = `import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

key = Ed25519PrivateKey.generate()
private_key = key.private_bytes_raw().hex()  # keep it like a password
httpx.post(
    "https://YOUR-FIREWALL/v1/identity/register-identity",
    headers={"Authorization": "Bearer THE-AGENTS-API-KEY"},
    json={"public_key": key.public_key().public_bytes_raw().hex()},
).raise_for_status()`;

function AgentIdentityCard() {
  const [copied, setCopied] = useState(false);

  function handleCopy() {
    navigator.clipboard.writeText(REGISTER_KEY);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  return (
    <div className="material-panel rounded-xl p-5 space-y-4">
      <div className="flex items-center gap-2 pb-3 border-b border-hairline">
        <div className="flex h-7 w-7 items-center justify-center rounded-md bg-accent-soft text-accent">
          <Fingerprint size={15} />
        </div>
        <div>
          <h3 className="text-[14px] font-semibold text-ink-primary">Signed Messages</h3>
          <span className="text-[11px] text-ink-muted">Register an Agent&apos;s Ed25519 Public Key</span>
        </div>
      </div>

      <div className="space-y-3 text-[12px] text-ink-secondary leading-relaxed">
        <p>
          An agent can sign what it sends. The firewall refuses a signed message that was changed, or
          that was not signed with the agent&apos;s registered key. Unsigned messages are still accepted.
        </p>
        <p>
          The agent registers its public key once, with its own API key. It can&apos;t be replaced later,
          and the private key never leaves the agent:
        </p>
        <pre className="font-mono text-[10px] text-ink-primary bg-surface-sunken p-3 rounded-lg border border-hairline overflow-x-auto">
          {REGISTER_KEY}
        </pre>
        <p>
          Then give the private key to the SDK, as <code>agent_private_key</code> (Python) or{" "}
          <code>agentPrivateKey</code> (TypeScript).
        </p>
        <Button variant="outline" size="sm" onClick={handleCopy} className="gap-1.5 text-[11px]">
          {copied ? <CheckCircle2 size={12} /> : <Copy size={12} />}
          {copied ? "Copied" : "Copy code"}
        </Button>
      </div>
    </div>
  );
}

function DelegationMinter() {
  const [agentList, setAgentList] = useState<Agent[]>([]);
  const [selectedId, setSelectedId] = useState<string>("");
  const [caveats, setCaveats] = useState("task_type=research, max_depth=2");
  const [token, setToken] = useState<DelegationToken | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    agents.list().then((a) => {
      setAgentList(a as Agent[]);
      if (a.length > 0) setSelectedId(a[0].id);
    });
  }, []);

  async function handleMint() {
    if (!selectedId) return;
    setLoading(true);
    setToken(null);
    setError(null);
    try {
      const parsed = caveats.split(",").map((c) => c.trim()).filter(Boolean);
      const result = await delegation.mint(selectedId, parsed);
      setToken(result.token);
    } catch (err) {
      setError(err instanceof Error ? err.message : "The token could not be created");
    } finally {
      setLoading(false);
    }
  }

  function handleCopy() {
    navigator.clipboard.writeText(JSON.stringify(token));
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  return (
    <div className="material-panel rounded-xl p-5 space-y-4">
      <div className="flex items-center gap-2 pb-3 border-b border-hairline">
        <div className="flex h-7 w-7 items-center justify-center rounded-md bg-review-soft text-review">
          <Link2 size={15} />
        </div>
        <div>
          <h3 className="text-[14px] font-semibold text-ink-primary">Macaroon Token Minter</h3>
          <span className="text-[11px] text-ink-muted">Mint Scoped Caveat Chains</span>
        </div>
      </div>

      <div className="space-y-3">
        <div>
          <div className="eyebrow mb-1.5">Delegate Target Agent</div>
          <select
            value={selectedId}
            onChange={(e) => setSelectedId(e.target.value)}
            className="w-full rounded-lg border border-hairline bg-surface-elevated px-3 py-2 text-[12px] font-mono text-ink-primary focus:outline-none focus:border-accent"
          >
            {agentList.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name} ({a.id.slice(0, 8)}...)
              </option>
            ))}
          </select>
        </div>

        <div>
          <div className="eyebrow mb-1.5">Caveats (Comma-separated)</div>
          <Input
            value={caveats}
            onChange={(e) => setCaveats(e.target.value)}
            className="font-mono text-[12px]"
            placeholder="task_type=research, max_depth=2"
          />
          <p className="mt-1.5 text-[11px] text-ink-muted">
            What the token may be used for: task_type, resource_type, action, max_risk, max_depth,
            receiver (agent id) and expires (Unix time).
          </p>
        </div>

        <Button
          onClick={handleMint}
          disabled={!selectedId || loading}
          variant="secondary"
          size="sm"
          className="gap-2 font-mono text-[12px]"
        >
          {loading ? <Loader2 size={13} className="animate-spin" /> : <Plus size={13} />}
          {loading ? "Minting..." : "Mint Macaroon Token"}
        </Button>

        {error && <p className="text-[12px] text-block">{error}</p>}

        {token && (
          <div className="rounded-lg border border-hairline bg-surface-elevated p-3.5 space-y-2">
            <div className="text-[11px] text-allow font-mono font-semibold flex items-center gap-1">
              <ShieldCheck size={13} /> Token Minted Successfully
            </div>
            <div>
              <div className="eyebrow mb-0.5">Token Identifier</div>
              <div className="font-mono text-[11px] text-ink-primary truncate">{token.identifier}</div>
            </div>
            <div className="flex flex-wrap gap-1 pt-1">
              {token.caveats.map((c, i) => (
                <Badge key={i} variant="allow" className="text-[10px]">{c}</Badge>
              ))}
            </div>
            <div>
              <div className="eyebrow mb-0.5">Token (not shown again)</div>
              <div className="font-mono text-[10px] break-all text-ink-muted bg-surface-sunken p-1.5 rounded border border-hairline">
                {JSON.stringify(token)}
              </div>
            </div>
            <Button variant="outline" size="sm" onClick={handleCopy} className="gap-1.5 text-[11px]">
              {copied ? <CheckCircle2 size={12} /> : <Copy size={12} />}
              {copied ? "Copied" : "Copy token"}
            </Button>
          </div>
        )}
      </div>
    </div>
  );
}

function DelegationVerifier() {
  const [tokenInput, setTokenInput] = useState("");
  const [result, setResult] = useState<{ valid: boolean; reason: string; caveats: string[] } | null>(null);
  const [loading, setLoading] = useState(false);

  async function handleVerify() {
    if (!tokenInput.trim()) return;
    setLoading(true);
    try {
      const res = await delegation.verify(tokenInput.trim());
      setResult(res);
    } catch (err) {
      const reason = err instanceof Error ? err.message : "Verification failed";
      setResult({ valid: false, reason, caveats: [] });
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="material-panel rounded-xl p-5 space-y-4">
      <div className="flex items-center gap-2 pb-3 border-b border-hairline">
        <div className="flex h-7 w-7 items-center justify-center rounded-md bg-allow-soft text-allow">
          <ShieldCheck size={15} />
        </div>
        <div>
          <h3 className="text-[14px] font-semibold text-ink-primary">Token Verification Gate</h3>
          <span className="text-[11px] text-ink-muted">Validate Scopes & Caveat Signatures</span>
        </div>
      </div>

      <div className="space-y-3">
        <div>
          <div className="eyebrow mb-1.5">Compact Token String</div>
          <Input
            value={tokenInput}
            onChange={(e) => setTokenInput(e.target.value)}
            className="font-mono text-[12px]"
            placeholder='{"location": ..., "caveats": [...], "signature": ...}'
          />
        </div>

        <Button
          onClick={handleVerify}
          disabled={!tokenInput.trim() || loading}
          variant="secondary"
          size="sm"
          className="gap-2 font-mono text-[12px]"
        >
          {loading ? <Loader2 size={13} className="animate-spin" /> : <ShieldCheck size={13} />}
          Verify Macaroon Token
        </Button>

        {result && (
          <div
            className={`rounded-lg border p-3 text-[12px] font-mono ${
              result.valid
                ? "border-allow/30 bg-allow/10 text-allow"
                : "border-block/30 bg-block/10 text-block"
            }`}
          >
            <div className="font-bold flex items-center gap-1.5 mb-1">
              {result.valid ? <ShieldCheck size={13} /> : <Lock size={13} />}
              {result.valid ? "VALID: issued by this workspace, unchanged" : "INVALID TOKEN"}
            </div>
            <div className="text-[11px] opacity-90">
              {result.valid ? result.caveats.join(", ") : result.reason}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
