"use client";

import { useCallback, useState, type FormEvent } from "react";
import { Check, Copy, KeyRound, KeySquare, Loader2, Plus } from "lucide-react";
import { apiKeys, workspaces } from "@/lib/api";
import type { ApiKeyItem, Workspace } from "@/lib/types";
import { usePolling } from "@/hooks/use-polling";
import { PageHeader } from "@/components/layout/page-header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { EmptyState } from "@/components/ui/empty-state";
import { Input } from "@/components/ui/input";
import { LoadError } from "@/components/ui/load-error";
import { Select } from "@/components/ui/select";
import { TableSkeleton } from "@/components/ui/skeleton";
import { useToast } from "@/components/ui/toast";

const EXPIRY = [
  { value: "30", label: "After 30 days" },
  { value: "90", label: "After 90 days" },
  { value: "365", label: "After 1 year" },
  { value: "", label: "Never" },
];
const DAY = 24 * 60 * 60 * 1000;

function day(date: string | null | undefined): string {
  return date ? new Date(date).toLocaleDateString(undefined, { dateStyle: "medium" }) : "—";
}

function Expiry({ date, now }: { date?: string | null; now: number }) {
  if (!date) return <>Never</>;
  const left = new Date(date).getTime() - now;
  if (left <= 0) return <Badge variant="block">Expired {day(date)}</Badge>;
  if (left < 14 * DAY) return <Badge variant="warning">{day(date)}</Badge>;
  return <>{day(date)}</>;
}

/** A key that was just made. The server keeps only a hash, so this is the one chance to copy it. */
function NewKey({ name, value }: { name: string; value: string }) {
  const [copied, setCopied] = useState(false);

  async function copy() {
    await navigator.clipboard.writeText(value);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  }

  return (
    <div role="status" className="mt-4 rounded-xl border border-review/30 bg-review/10 p-4">
      <div className="mb-1 flex items-center gap-2 text-[13px] font-medium text-ink-primary">
        <KeyRound size={14} className="text-review" />
        {name}
      </div>
      <p className="mb-2 text-[12px] text-ink-muted">Copy it now. It will not be shown again.</p>
      <div className="flex items-center gap-2">
        <code className="flex-1 break-all rounded-lg border border-hairline bg-surface-sunken px-3 py-2 font-mono text-[12px] text-allow">
          {value}
        </code>
        <Button variant="outline" size="sm" onClick={copy} aria-label="Copy key">
          {copied ? <Check size={14} className="text-allow" /> : <Copy size={14} />}
        </Button>
      </div>
    </div>
  );
}

export default function ApiKeysPage() {
  const { toast } = useToast();
  const [now] = useState(() => Date.now());
  const [name, setName] = useState("");
  const [days, setDays] = useState("90");
  const [busy, setBusy] = useState(false);
  const [created, setCreated] = useState<{ name: string; value: string } | null>(null);
  const [workspaceKey, setWorkspaceKey] = useState<string | null>(null);

  const keys = usePolling<ApiKeyItem[]>(useCallback(() => apiKeys.list(), []), 30000);
  const ws = usePolling<Workspace>(useCallback(() => workspaces.me(), []), 30000);

  async function run(action: () => Promise<void>) {
    setBusy(true);
    try {
      await action();
    } catch (err) {
      toast({
        title: "That did not work",
        description: err instanceof Error ? err.message : "Unknown error",
        variant: "error",
      });
    } finally {
      setBusy(false);
    }
  }

  function create(e: FormEvent) {
    e.preventDefault();
    void run(async () => {
      const key = await apiKeys.create({
        name: name.trim(),
        expires_in_days: days ? Number(days) : null,
      });
      setCreated({ name: key.name, value: key.api_key });
      setName("");
      keys.refresh();
    });
  }

  function revoke(key: ApiKeyItem) {
    if (!confirm(`Revoke "${key.name}"? Anything that uses it stops working at once.`)) return;
    void run(async () => {
      await apiKeys.revoke(key.id);
      toast({ title: `"${key.name}" was revoked`, variant: "success" });
      keys.refresh();
    });
  }

  function replaceWorkspaceKey() {
    if (!confirm("Replace the workspace key? Anything that uses the old one stops working at once."))
      return;
    void run(async () => {
      setWorkspaceKey(await workspaces.replaceKey());
      ws.refresh();
    });
  }

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Governance"
        title="API Keys"
        description="Keys for scripts, SDKs and n8n. They keep working when people sign in, sign out or change their password."
        trailing={
          keys.loading && keys.data ? (
            <Loader2 size={16} className="animate-spin text-accent" />
          ) : undefined
        }
      />

      <LoadError error={keys.error} />

      <div className="material-panel max-w-2xl rounded-2xl p-6">
        <div className="eyebrow mb-3 flex items-center gap-1.5">
          <Plus size={13} className="text-accent" />
          <span>Create a key</span>
        </div>
        <form onSubmit={create} className="flex flex-col gap-3 sm:flex-row sm:items-end">
          <Input
            label="What is it for?"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. n8n production"
            maxLength={100}
            required
          />
          <div className="shrink-0 sm:w-40">
            <Select
              label="Expires"
              value={days}
              onChange={(e) => setDays(e.target.value)}
              options={EXPIRY}
            />
          </div>
          <Button type="submit" disabled={busy || !name.trim()} className="shrink-0">
            Create key
          </Button>
        </form>
        <p className="mt-3 text-[12px] leading-relaxed text-ink-muted">
          An API key can do everything in this workspace, so keep it like a password. An agent that
          only sends messages should use its own key from the Agent Registry.
        </p>
        {created && <NewKey key={created.value} name={created.name} value={created.value} />}
      </div>

      <div className="material-panel overflow-hidden rounded-xl">
        <div className="border-b border-hairline px-5 py-3.5">
          <span className="eyebrow">Active keys</span>
        </div>
        {keys.loading && !keys.data && <TableSkeleton rows={3} cols={6} />}
        {keys.data?.length === 0 && (
          <EmptyState
            icon={<KeySquare size={24} />}
            title="No API keys yet"
            description="Create one key for each script or tool, so you can revoke one without breaking the others."
          />
        )}
        {keys.data && keys.data.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[13px]">
              <thead>
                <tr className="border-b border-hairline bg-surface-elevated/40 text-[10.5px] uppercase tracking-wide text-ink-muted">
                  <th className="px-5 py-3 font-medium">Name</th>
                  <th className="px-5 py-3 font-medium">Key</th>
                  <th className="px-5 py-3 font-medium">Created</th>
                  <th className="px-5 py-3 font-medium">Last used</th>
                  <th className="px-5 py-3 font-medium">Expires</th>
                  <th className="px-5 py-3 text-right font-medium">Actions</th>
                </tr>
              </thead>
              <tbody>
                {keys.data.map((key) => (
                  <tr key={key.id} className="border-t border-hairline/60 text-ink-muted">
                    <td className="px-5 py-3.5 font-semibold text-ink-primary">{key.name}</td>
                    <td className="px-5 py-3.5 font-mono text-[12px]">{key.key_prefix}</td>
                    <td className="px-5 py-3.5">
                      {day(key.created_at)}
                      {key.created_by && <div className="text-[11.5px]">{key.created_by}</div>}
                    </td>
                    <td className="px-5 py-3.5">
                      {key.last_used_at ? new Date(key.last_used_at).toLocaleString() : "Not yet"}
                    </td>
                    <td className="px-5 py-3.5">
                      <Expiry date={key.expires_at} now={now} />
                    </td>
                    <td className="px-5 py-3.5 text-right">
                      <Button variant="danger" size="xs" disabled={busy} onClick={() => revoke(key)}>
                        Revoke
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="material-panel max-w-2xl rounded-2xl p-6">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
          <div>
            <div className="eyebrow mb-1">Workspace key</div>
            <p className="text-[12.5px] leading-relaxed text-ink-muted">
              Every workspace has one key that starts with <code>ws_</code>. It can do everything and
              never expires.
              {ws.data?.api_key_created_at && ` Yours is from ${day(ws.data.api_key_created_at)}.`}
            </p>
          </div>
          <Button
            variant="outline"
            size="sm"
            disabled={busy}
            onClick={replaceWorkspaceKey}
            className="shrink-0"
          >
            Replace key
          </Button>
        </div>
        {workspaceKey && <NewKey key={workspaceKey} name="Workspace key" value={workspaceKey} />}
      </div>
    </div>
  );
}
