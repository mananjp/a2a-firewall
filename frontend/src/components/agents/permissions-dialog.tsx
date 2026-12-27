"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import { Loader2, Send, Trash2, X } from "lucide-react";
import { useAccess } from "@/components/access";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useToast } from "@/components/ui/toast";
import { agents, workspaces } from "@/lib/api";
import type { Agent, AgentPermission } from "@/lib/types";

const DECISIONS = [
  { value: "allow", label: "Allow" },
  { value: "block", label: "Block" },
];

/** Which agents one agent may write to, and with which tasks. */
export function PermissionsDialog({
  agent,
  others,
  onClose,
}: {
  agent: Agent;
  others: Agent[];
  onClose: () => void;
}) {
  const { can } = useAccess();
  const { toast } = useToast();
  const mayChange = can("agents:write");
  const [permissions, setPermissions] = useState<AgentPermission[] | null>(null);
  const [blockedByDefault, setBlockedByDefault] = useState(true);
  const [chosen, setChosen] = useState("");
  const [taskType, setTaskType] = useState("");
  const [decision, setDecision] = useState("allow");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // An agent that was registered a moment ago can appear while this is open
  const receiver = chosen || others[0]?.id || "";

  const load = useCallback(async () => {
    try {
      const [found, workspace] = await Promise.all([agents.permissions(agent.id), workspaces.me()]);
      setPermissions(found);
      setBlockedByDefault(workspace.default_deny);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load the permissions");
    }
  }, [agent.id]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  async function change(work: () => Promise<unknown>, done: string) {
    setSaving(true);
    try {
      await work();
      await load();
      toast({ title: done, variant: "success" });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save this");
    } finally {
      setSaving(false);
    }
  }

  function add(e: FormEvent) {
    e.preventDefault();
    void change(
      () =>
        agents.createPermission(agent.id, {
          receiver_id: receiver,
          task_type: taskType.trim() || undefined,
          allowed: decision === "allow",
        }),
      "Permission saved"
    ).then(() => setTaskType(""));
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4">
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="permissions-title"
        className="relative w-full max-w-2xl rounded-2xl bg-surface border border-hairline p-6 shadow-2xl space-y-5 max-h-[90vh] overflow-y-auto"
      >
        <div className="flex items-start justify-between border-b border-hairline pb-4 gap-4">
          <div>
            <h2
              id="permissions-title"
              className="flex items-center gap-2 text-lg font-bold text-ink-primary"
            >
              <Send className="text-accent" size={17} />
              What {agent.name} may send
            </h2>
            <p className="text-xs text-ink-muted mt-1">
              {blockedByDefault
                ? "Messages that aren't listed here are blocked."
                : "Messages that aren't listed here are allowed, because this workspace doesn't block by default."}{" "}
              A line for one task type counts more than a line for any task.
            </p>
          </div>
          <button
            onClick={onClose}
            aria-label="Close"
            className="rounded-lg p-1.5 text-ink-muted hover:text-ink-primary hover:bg-surface-elevated transition-all"
          >
            <X size={18} />
          </button>
        </div>

        {error && (
          <div role="alert" className="rounded-lg border border-block/30 bg-block/10 px-3 py-2 text-[12px] text-block">
            {error}
          </div>
        )}

        {permissions === null && !error && (
          <Loader2 size={16} className="text-accent animate-spin" aria-label="Loading" />
        )}

        {permissions?.length === 0 && (
          <p className="rounded-lg border border-hairline bg-surface-elevated/40 px-4 py-5 text-center text-xs text-ink-muted">
            Nothing has been set for {agent.name} yet.
          </p>
        )}

        {permissions && permissions.length > 0 && (
          <div className="rounded-lg border border-hairline overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="bg-surface-elevated/60 text-ink-muted">
                  <th className="px-3 py-2 font-medium">To</th>
                  <th className="px-3 py-2 font-medium">Task type</th>
                  <th className="px-3 py-2 font-medium">Decision</th>
                  <th className="px-3 py-2" />
                </tr>
              </thead>
              <tbody>
                {permissions.map((p) => (
                  <tr key={p.id} className="border-t border-hairline/50">
                    <td className="px-3 py-2 font-medium text-ink-primary">{p.receiver_name}</td>
                    <td className="px-3 py-2 font-mono text-ink-muted">{p.task_type ?? "any"}</td>
                    <td className="px-3 py-2">
                      <Badge variant={p.allowed ? "allow" : "block"}>
                        {p.allowed ? "Allowed" : "Blocked"}
                      </Badge>
                    </td>
                    <td className="px-3 py-1.5 text-right">
                      {mayChange && (
                        <Button
                          variant="ghost"
                          size="xs"
                          disabled={saving}
                          aria-label={`Remove ${p.task_type ?? "any"} to ${p.receiver_name}`}
                          onClick={() =>
                            void change(
                              () => agents.removePermission(agent.id, p.id),
                              "Permission removed"
                            )
                          }
                        >
                          <Trash2 size={12} />
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {mayChange && others.length === 0 && (
          <p className="text-xs text-ink-muted">Register a second agent to allow messages to it.</p>
        )}

        {mayChange && others.length > 0 && (
          <form
            onSubmit={add}
            className="grid gap-3 rounded-xl border border-hairline bg-surface-elevated p-3.5 sm:grid-cols-[1fr_1fr_110px_auto] sm:items-end"
          >
            <Select
              label="To"
              value={receiver}
              onChange={(e) => setChosen(e.target.value)}
              options={others.map((a) => ({ value: a.id, label: a.name }))}
            />
            <Input
              label="Task type (empty: any)"
              value={taskType}
              onChange={(e) => setTaskType(e.target.value)}
              placeholder="research"
            />
            <Select
              label="Decision"
              value={decision}
              onChange={(e) => setDecision(e.target.value)}
              options={DECISIONS}
            />
            <Button type="submit" size="md" disabled={saving || !receiver}>
              {saving ? "Saving…" : "Save"}
            </Button>
          </form>
        )}
      </div>
    </div>
  );
}
