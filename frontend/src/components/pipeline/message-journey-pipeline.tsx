"use client";

import { useState } from "react";
import {
  Binary,
  BrainCircuit,
  Bug,
  Clock,
  Contact,
  FileCode,
  Fingerprint,
  Gauge,
  Lock,
  PackageSearch,
  ShieldCheck,
} from "lucide-react";
import { Badge, decisionVariant } from "@/components/ui/badge";
import type { PipelineStep } from "@/lib/types";

const CHECKS: Record<string, { name: string; icon: typeof Gauge; about: string }> = {
  rate_limit: { name: "Rate limit", icon: Gauge, about: "How many messages this agent sends per minute." },
  identity: { name: "Identity", icon: Fingerprint, about: "The signature of the message and its delegation token, if it has them." },
  preflight: { name: "Preflight", icon: ShieldCheck, about: "Size, age, repeated messages, loops between agents, and suspended agents." },
  schema: { name: "Schema", icon: FileCode, about: "The format that is set for this task type, if there is one." },
  permissions: { name: "Permissions", icon: Lock, about: "Whether this agent may send this task type to this receiver." },
  rules: { name: "Rules", icon: Binary, about: "Attack patterns, and the policies of this workspace." },
  ips_signatures: { name: "Known attacks", icon: Bug, about: "Signatures of known attacks and your own threat indicators." },
  pii_scan: { name: "Personal data", icon: Contact, about: "Payment cards, Aadhaar, PAN, email addresses and other personal data." },
  cve_risk: { name: "Software", icon: PackageSearch, about: "Known vulnerabilities in the software that the agent runs." },
  groq: { name: "AI model", icon: BrainCircuit, about: "Judges messages that are harmful only by their meaning." },
};

/** These run for every message that gets that far. The others only report what they found. */
const ALWAYS = ["rate_limit", "identity", "preflight", "schema", "permissions", "rules", "groq"];

export interface CheckedMessage {
  decision: string;
  would_decide?: string | null;
  decision_reason?: string | null;
  total_latency_ms?: number | null;
  steps?: PipelineStep[];
  violations?: { type?: string; violation_type?: string }[];
}

type Status = { label: string; tone: "ok" | "found" | "off" };

function statusOf(check: string, step: PipelineStep | undefined, reached: boolean): Status {
  if (!step) return { label: reached ? "No record" : "Not reached", tone: "off" };
  if (step.found) return { label: "Found", tone: "found" };
  if (check === "groq" && !step.attributes.called) return { label: "Not used", tone: "off" };
  if (check === "identity" && !step.attributes.signed)
    return { label: step.attributes.delegated ? "Token valid" : "Not signed", tone: "off" };
  return { label: "OK", tone: "ok" };
}

function duration(ms: number | null) {
  if (ms === null) return null;
  return ms === 0 ? "<1 ms" : `${ms} ms`;
}

/** What each check of the pipeline did with one message, as the firewall recorded it. */
export function MessageJourneyPipeline({
  task,
  className = "",
}: {
  task: CheckedMessage;
  className?: string;
}) {
  const [selected, setSelected] = useState<string | null>(null);
  const steps = new Map((task.steps ?? []).map((s) => [s.check, s]));
  const checks = Object.keys(CHECKS).filter((c) => ALWAYS.includes(c) || steps.has(c));
  const last = Math.max(-1, ...checks.flatMap((c, i) => (steps.has(c) ? [i] : [])));

  const verdict = task.would_decide ?? task.decision;
  const foundStyle =
    verdict === "block"
      ? "border-block/50 bg-block/10 text-block"
      : "border-review/50 bg-review/10 text-review";
  const reasons = [
    ...new Set(
      [task.decision_reason, ...(task.violations ?? []).map((v) => v.violation_type ?? v.type)].filter(
        Boolean
      )
    ),
  ];
  const open = selected ? steps.get(selected) : undefined;

  return (
    <div className={`material-panel rounded-xl p-4 sm:p-5 ${className}`}>
      <div className="mb-4 flex flex-wrap items-center gap-2 text-[12.5px]">
        <Badge variant={decisionVariant(verdict)}>
          {task.would_decide && task.would_decide !== "allow"
            ? task.would_decide === "block"
              ? "would block"
              : "would hold"
            : task.decision}
        </Badge>
        <span className="min-w-0 flex-1 break-words text-ink-muted">
          {reasons.length ? reasons.join(", ") : "Nothing found"}
        </span>
        {task.total_latency_ms != null && (
          <span className="flex items-center gap-1.5 font-mono text-[11px] text-ink-muted">
            <Clock size={12} /> {duration(task.total_latency_ms)} in total
          </span>
        )}
      </div>

      <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4 lg:grid-cols-7">
        {checks.map((check, i) => {
          const { name, icon: Icon } = CHECKS[check];
          const step = steps.get(check);
          const status = statusOf(check, step, i < last);
          return (
            <button
              key={check}
              type="button"
              aria-pressed={selected === check}
              onClick={() => setSelected(selected === check ? null : check)}
              className={`flex flex-col items-start gap-1.5 rounded-xl border p-3 text-left transition-colors hover:border-hairline-strong ${
                status.tone === "found"
                  ? foundStyle
                  : status.tone === "ok"
                    ? "border-hairline bg-surface text-allow"
                    : "border-hairline bg-surface-sunken text-ink-muted"
              } ${selected === check ? "ring-2 ring-accent/35" : ""}`}
            >
              <Icon size={15} />
              <span className="text-[12px] font-semibold text-ink-primary">{name}</span>
              <span className="flex w-full items-center justify-between gap-1 text-[10.5px]">
                <span className="font-semibold">{status.label}</span>
                {step && <span className="font-mono text-ink-muted">{duration(step.duration_ms)}</span>}
              </span>
            </button>
          );
        })}
      </div>

      {selected && (
        <div className="mt-4 rounded-xl border border-hairline bg-surface-elevated p-4 text-[12px]">
          <div className="font-semibold text-ink-primary">{CHECKS[selected].name}</div>
          <p className="mt-1 text-ink-muted">{CHECKS[selected].about}</p>
          {open ? (
            <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 font-mono text-[11px]">
              {Object.entries(open.attributes).map(([key, value]) => (
                <div key={key} className="contents">
                  <dt className="text-ink-muted">{key.replaceAll("_", " ")}</dt>
                  <dd className="break-words text-ink-primary">
                    {value === null || value === "" ? "–" : typeof value === "object" ? JSON.stringify(value) : String(value)}
                  </dd>
                </div>
              ))}
            </dl>
          ) : (
            <p className="mt-2 text-ink-primary">
              {checks.indexOf(selected) < last
                ? "This message is from an older version, which kept no record of this check."
                : "The message was decided before this check."}
            </p>
          )}
        </div>
      )}
    </div>
  );
}
