"use client";

import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useToast } from "@/components/ui/toast";
import { agents } from "@/lib/api";
import type { Agent, AgentAutonomy, AgentDetails } from "@/lib/types";

export const AUTONOMY: Record<AgentAutonomy, string> = {
  suggests: "Only suggests",
  asks_first: "Acts after a person agreed",
  acts_alone: "Acts on its own",
};

const AUTONOMY_OPTIONS = [
  { value: "", label: "Not stated" },
  ...Object.entries(AUTONOMY).map(([value, label]) => ({ value, label })),
];

/** Who answers for an agent and what it is for. An auditor asks this first. */
export function AgentDetailsFields({
  value,
  onChange,
}: {
  value: AgentDetails;
  onChange: (value: AgentDetails) => void;
}) {
  return (
    <div className="grid gap-4 sm:grid-cols-2">
      <Input
        label="Owner"
        value={value.owner ?? ""}
        onChange={(e) => onChange({ ...value, owner: e.target.value })}
        placeholder="The person who answers for it"
        maxLength={300}
      />
      <Select
        label="Autonomy"
        value={value.autonomy ?? ""}
        onChange={(e) =>
          onChange({ ...value, autonomy: (e.target.value || null) as AgentAutonomy | null })
        }
        options={AUTONOMY_OPTIONS}
      />
      <div className="sm:col-span-2">
        <Input
          label="Purpose"
          value={value.purpose ?? ""}
          onChange={(e) => onChange({ ...value, purpose: e.target.value })}
          placeholder="Answers questions about loan applications"
          maxLength={300}
        />
      </div>
    </div>
  );
}

function Dialog({
  title,
  onClose,
  children,
}: {
  title: string;
  onClose: () => void;
  children: ReactNode;
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4">
      <div
        role="dialog"
        aria-modal="true"
        aria-label={title}
        className="relative w-full max-w-lg rounded-2xl bg-surface border border-hairline p-6 shadow-2xl space-y-5 max-h-[90vh] overflow-y-auto"
      >
        <div className="flex items-start justify-between gap-4">
          <h2 className="text-lg font-bold text-ink-primary">{title}</h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            className="rounded-lg p-1.5 text-ink-muted hover:text-ink-primary hover:bg-surface-elevated transition-all"
          >
            <X size={18} />
          </button>
        </div>
        {children}
      </div>
    </div>
  );
}

export function AgentDetailsDialog({
  agent,
  onClose,
  onSaved,
}: {
  agent: Agent;
  onClose: () => void;
  onSaved: () => void;
}) {
  const { toast } = useToast();
  const [details, setDetails] = useState<AgentDetails>({
    owner: agent.owner,
    purpose: agent.purpose,
    autonomy: agent.autonomy,
  });
  const [saving, setSaving] = useState(false);

  async function save(e: FormEvent) {
    e.preventDefault();
    setSaving(true);
    try {
      await agents.update(agent.id, details);
      toast({ title: "Saved", variant: "success" });
      onSaved();
      onClose();
    } catch (err) {
      toast({
        title: "Could not save this",
        description: err instanceof Error ? err.message : "Unknown error",
        variant: "error",
      });
      setSaving(false);
    }
  }

  return (
    <Dialog title={`About ${agent.name}`} onClose={onClose}>
      <form onSubmit={save} className="space-y-5">
        <AgentDetailsFields value={details} onChange={setDetails} />
        <Button type="submit" size="sm" disabled={saving}>
          {saving ? "Saving…" : "Save"}
        </Button>
      </form>
    </Dialog>
  );
}

export function StopAllDialog({
  onClose,
  onStopped,
}: {
  onClose: () => void;
  onStopped: () => void;
}) {
  const { toast } = useToast();
  const [reason, setReason] = useState("");
  const [stopping, setStopping] = useState(false);

  async function stop(e: FormEvent) {
    e.preventDefault();
    setStopping(true);
    try {
      await agents.stopAll(reason.trim());
      onStopped();
      onClose();
    } catch (err) {
      toast({
        title: "Could not stop the agents",
        description: err instanceof Error ? err.message : "Unknown error",
        variant: "error",
      });
      setStopping(false);
    }
  }

  return (
    <Dialog title="Stop all agents?" onClose={onClose}>
      <form onSubmit={stop} className="space-y-5">
        <p className="text-[13px] leading-relaxed text-ink-muted">
          The firewall will refuse every message from every agent in this workspace, also in
          log-only mode, until someone resumes them. Work that is under way will fail.
        </p>
        <Input
          label="Reason (goes in the audit log)"
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          maxLength={300}
          autoFocus
        />
        <div className="flex gap-2">
          <Button type="submit" variant="danger" size="sm" disabled={stopping}>
            {stopping ? "Stopping…" : "Stop all agents"}
          </Button>
          <Button variant="secondary" size="sm" onClick={onClose}>
            Cancel
          </Button>
        </div>
      </form>
    </Dialog>
  );
}
