"use client";

import { useState, useCallback } from "react";
import Link from "next/link";
import { review } from "@/lib/api";
import { usePolling } from "@/hooks/use-polling";
import type { ReviewItem } from "@/lib/types";
import { useAccess } from "@/components/access";
import { PageHeader } from "@/components/layout/page-header";
import { Card } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { EmptyState } from "@/components/ui/empty-state";
import { TableSkeleton } from "@/components/ui/skeleton";
import { CheckCircle2, XCircle, Clock, Loader2 } from "lucide-react";
import { motion, AnimatePresence } from "framer-motion";

// Checks that could not run, as opposed to checks that found something
const GAPS: Record<string, string> = {
  semantic_layer_unavailable: "The AI check was unavailable",
  partial_inspection: "The message is too long to check completely",
};

function whyHeld(r: ReviewItem): string {
  if (!r.violations) return r.decision_reason ?? "Not recorded";
  const reasons = r.violations.map(
    (v) => GAPS[v.type] ?? `Found: ${v.type.replaceAll("_", " ")} (${v.severity})`
  );
  if (r.policy) reasons.unshift(`The policy "${r.policy}" asks for a review`);
  if (r.decision_reason) reasons.unshift(r.decision_reason);
  return reasons.join(". ") || "Its risk score is in the review range";
}

export default function ReviewQueuePage() {
  const [error, setError] = useState<string | null>(null);
  const [actionLoading, setActionLoading] = useState<string | null>(null);
  const [notes, setNotes] = useState<Record<string, string>>({});
  const canDecide = useAccess().can("review:decide");

  const {
    data,
    loading,
    error: loadErr,
    refresh,
  } = usePolling<ReviewItem[]>(
    useCallback((_signal) => review.list(), []),
    4000
  );
  const { data: latest, refresh: refreshDecided } = usePolling<ReviewItem[]>(
    useCallback((_signal) => review.list("decided"), []),
    15000
  );
  const decided = latest?.filter((r) => r.decided_at) ?? [];

  async function onDecide(token: string, action: "approve" | "reject") {
    setError(null);
    setActionLoading(token + action);
    try {
      await review.decide(token, action, notes[token]?.trim() || undefined);
      refresh();
      refreshDecided();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to submit review verdict");
    } finally {
      setActionLoading(null);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <PageHeader
          eyebrow="Human-in-the-Loop"
          title="Manual Review Queue"
          description="Messages held until a person approves or rejects them."
          trailing={loading && data ? <Loader2 size={16} className="text-accent animate-spin" /> : undefined}
        />
        {data && data.length > 0 && (
          <Badge variant="review" className="font-mono text-[12px] px-3 py-1">
            {data.length} {data.length === 1 ? "Item Pending" : "Items Pending"}
          </Badge>
        )}
      </div>

      {(error || loadErr) && (
        <div className="rounded-lg border border-block/30 bg-block/10 px-4 py-3 text-[13px] text-block font-mono">
          {error || loadErr?.message}
        </div>
      )}

      {loading && !data && <TableSkeleton rows={4} cols={3} />}

      {!loading && data && data.length === 0 && (
        <EmptyState
          icon={<CheckCircle2 size={24} className="text-allow" />}
          title="Nothing waiting on you"
          description="Messages appear here when a policy asks for a review, their risk score is unclear, or a check could not run."
        />
      )}

      {data && data.length > 0 && (
        <div className="space-y-4">
          <AnimatePresence>
            {data.map((r) => (
              <motion.div
                key={r.id}
                layout
                initial={{ opacity: 0, y: 6 }}
                animate={{ opacity: 1, y: 0 }}
                exit={{ opacity: 0, scale: 0.98 }}
                className="material-panel rounded-xl p-5 border-l-4 border-l-review"
              >
                <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-hairline">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2.5">
                      <Badge variant="review">Review Hold</Badge>
                      <span className="font-mono text-[13px] font-bold text-ink-primary">
                        Task: {r.task_id}
                      </span>
                    </div>
                    <div className="text-[11px] font-mono text-ink-muted flex items-center gap-2">
                      <span>Token: {r.review_token.slice(0, 16)}...</span>
                      <span>•</span>
                      <span className="flex items-center gap-1 text-review">
                        <Clock size={11} /> Expires: {new Date(r.expires_at).toLocaleTimeString([], { timeZone: 'UTC' })} UTC
                      </span>
                    </div>
                  </div>

                  {/* Decision Action Buttons */}
                  {canDecide && <div className="flex items-center gap-2 shrink-0">
                    <Input
                      aria-label="Reason for your decision"
                      placeholder="Reason (optional)"
                      maxLength={500}
                      value={notes[r.review_token] ?? ""}
                      onChange={(e) => setNotes({ ...notes, [r.review_token]: e.target.value })}
                    />
                    <Button
                      onClick={() => onDecide(r.review_token, "approve")}
                      disabled={actionLoading === r.review_token + "approve"}
                      variant="success"
                      size="sm"
                      className="gap-1.5 font-mono text-[12px] whitespace-nowrap shrink-0"
                    >
                      <CheckCircle2 size={13} />
                      {actionLoading === r.review_token + "approve" ? "Approving..." : "Approve & Deliver"}
                    </Button>
                    <Button
                      onClick={() => onDecide(r.review_token, "reject")}
                      disabled={actionLoading === r.review_token + "reject"}
                      variant="danger"
                      size="sm"
                      className="gap-1.5 font-mono text-[12px] whitespace-nowrap shrink-0"
                    >
                      <XCircle size={13} />
                      {actionLoading === r.review_token + "reject" ? "Rejecting..." : "Reject & Block"}
                    </Button>
                  </div>}
                </div>

                <dl className="mt-4 grid grid-cols-1 sm:grid-cols-4 gap-3 text-[12px]">
                  <div className="sm:col-span-2">
                    <dt className="text-ink-muted">Why it was held</dt>
                    <dd className="text-ink-primary">{whyHeld(r)}</dd>
                  </div>
                  <div>
                    <dt className="text-ink-muted">From and to</dt>
                    <dd className="text-ink-primary">
                      {r.sender ?? "Unknown agent"} → {r.receiver ?? "Unknown agent"}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-ink-muted">Type and risk score</dt>
                    <dd className="text-ink-primary">
                      {r.task_type}, {r.risk_score.toFixed(2)}
                    </dd>
                  </div>
                </dl>
                <div className="mt-3 text-[12px]">
                  <div className="text-ink-muted mb-1">Message content</div>
                  <pre className="max-h-64 overflow-auto rounded-lg border border-hairline bg-surface-sunken p-3 font-mono text-[11.5px] text-ink-primary whitespace-pre-wrap break-words">
                    {JSON.stringify(r.payload, null, 2)}
                  </pre>
                </div>

                {r.trace_id && (
                  <Link
                    href={`/dashboard/traces/${r.trace_id}`}
                    className="mt-3 inline-block text-[12px] font-medium text-accent hover:underline"
                  >
                    See every check that ran
                  </Link>
                )}
              </motion.div>
            ))}
          </AnimatePresence>
        </div>
      )}

      {decided.length > 0 && (
        <Card>
          <h2 className="text-[14px] font-semibold text-ink-primary mb-3">Recent decisions</h2>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[12px]">
              <thead>
                <tr className="border-b border-hairline text-ink-muted">
                  <th className="py-2 pr-4 font-medium">Decision</th>
                  <th className="py-2 pr-4 font-medium">Decided by</th>
                  <th className="py-2 pr-4 font-medium">When</th>
                  <th className="py-2 pr-4 font-medium">Message type</th>
                  <th className="py-2 font-medium">Reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-hairline text-ink-primary">
                {decided.map((d) => (
                  <tr key={d.id}>
                    <td className="py-2 pr-4">
                      <Badge variant={d.status === "approved" ? "success" : "destructive"}>
                        {d.status === "approved" ? "Approved" : "Rejected"}
                      </Badge>
                    </td>
                    <td className="py-2 pr-4">{d.decided_by ?? "Not recorded"}</td>
                    <td className="py-2 pr-4 whitespace-nowrap">
                      {d.decided_at && new Date(d.decided_at).toLocaleString()}
                    </td>
                    <td className="py-2 pr-4 font-mono">{d.task_type}</td>
                    <td className="py-2">{d.reviewer_notes ?? ""}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}
