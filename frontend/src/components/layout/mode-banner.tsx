"use client";

import { useEffect, useState } from "react";
import Link from "next/link";
import { Eye, OctagonX } from "lucide-react";
import { useAccess } from "@/components/access";
import { Button } from "@/components/ui/button";
import { useToast } from "@/components/ui/toast";
import { agents, stats } from "@/lib/api";

/** Says on every page that all agents are stopped, or that the firewall only logs. */
export function ModeBanner() {
  const { workspace, can, refresh } = useAccess();
  const { toast } = useToast();
  const [resuming, setResuming] = useState(false);
  const [wouldStop, setWouldStop] = useState<number | null>(null);
  const stoppedAt = workspace?.agents_stopped_at;
  const logOnly = workspace?.enforcement === "log_only";

  useEffect(() => {
    if (!logOnly) return;
    stats
      .overview()
      .then((s) => setWouldStop(s.would_stop ?? null))
      .catch(() => {}); // not every role may read the numbers
  }, [logOnly]);

  async function resume() {
    setResuming(true);
    try {
      await agents.resumeAll();
      toast({ title: "Agents resumed", variant: "success" });
      await refresh();
    } catch (err) {
      toast({
        title: "Could not resume the agents",
        description: err instanceof Error ? err.message : "Unknown error",
        variant: "error",
      });
    } finally {
      setResuming(false);
    }
  }

  if (stoppedAt)
    return (
      <div
        role="status"
        className="mb-6 flex flex-col gap-3 rounded-lg border border-block/40 bg-block/10 p-4 sm:flex-row sm:items-center"
      >
        <OctagonX size={18} className="shrink-0 text-block" />
        <div className="flex-1 text-[13px] text-ink-primary">
          <strong className="block">All agents are stopped</strong>
          Every message has been refused since {new Date(stoppedAt).toLocaleString()}, until someone
          resumes the agents.
        </div>
        {can("soc:write") && (
          <Button size="sm" onClick={() => void resume()} disabled={resuming}>
            {resuming ? "Resuming…" : "Resume agents"}
          </Button>
        )}
      </div>
    );

  if (logOnly)
    return (
      <div
        role="status"
        className="mb-6 flex items-start gap-3 rounded-lg border border-review/30 bg-review/10 p-4"
      >
        <Eye size={18} className="mt-0.5 shrink-0 text-review" />
        <div className="flex-1 text-[13px] text-ink-primary">
          <strong className="block">Log-only mode: the firewall lets every message pass</strong>
          {wouldStop === null
            ? "It records what it would have blocked or held."
            : `So far it would have blocked or held ${wouldStop.toLocaleString()} ${wouldStop === 1 ? "message" : "messages"}.`}{" "}
          {can("policies:write") && (
            <Link href="/dashboard/workspace" className="text-accent hover:underline">
              Change the mode
            </Link>
          )}
        </div>
      </div>
    );

  return null;
}
