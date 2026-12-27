"use client";

import { useEffect, useState, useCallback } from "react";
import { compliance, complianceExtended } from "@/lib/api";
import type { ComplianceFramework, ComplianceRule, ComplianceReport } from "@/lib/types";
import { Header } from "@/components/layout/header";
import { Card, CardHeader, CardTitle, CardContent } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { LoadError } from "@/components/ui/load-error";
import { useToast } from "@/components/ui/toast";
import { ScrollText, ShieldCheck, Download, Layers } from "lucide-react";

const FRAMEWORK_LABELS: Record<string, { name: string; flag: string; desc: string }> = {
  RBI: { name: "Reserve Bank of India", flag: "🇮🇳", desc: "Blocks PAN and card numbers, holds transfers above ₹50,000 to another country for review." },
  DPDP: { name: "Digital Personal Data Protection", flag: "🇮🇳", desc: "Blocks Aadhaar numbers, holds PAN, email addresses and phone numbers for review." },
  HIPAA: { name: "Health Insurance Portability", flag: "🇺🇸", desc: "Blocks medical record numbers and SSNs, holds ICD-10 diagnosis codes for review." },
  "PCI-DSS": { name: "Payment Card Industry DSS", flag: "💳", desc: "Blocks card numbers and IBANs." },
  GDPR: { name: "General Data Protection Reg.", flag: "🇪🇺", desc: "Blocks IBANs, holds email addresses and phone numbers for review." },
  CCPA: { name: "California Consumer Privacy", flag: "🇺🇸", desc: "Blocks SSNs, holds email addresses and phone numbers for review." },
};

export default function CompliancePage() {
  const { toast } = useToast();
  const [available, setAvailable] = useState<Record<string, { rules_count: number; rule_names: string[] }>>({});
  const [installed, setInstalled] = useState<ComplianceFramework[]>([]);
  const [rules, setRules] = useState<ComplianceRule[]>([]);
  const [posture, setPosture] = useState<any>(null);
  const [selectedFramework, setSelectedFramework] = useState<string | null>(null);
  const [report, setReport] = useState<ComplianceReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<Error | null>(null);
  const [actionLoading, setActionLoading] = useState<string | null>(null);

  const failed = (title: string, e: unknown) =>
    toast({ title, description: e instanceof Error ? e.message : undefined, variant: "error" });

  const loadData = useCallback(async () => {
    try {
      const [avail, inst, rls, post] = await Promise.all([
        compliance.frameworks(),
        compliance.installed(),
        compliance.rules(),
        complianceExtended.posture().catch(() => null),
      ]);
      setAvailable(avail.frameworks);
      setInstalled(inst);
      setRules(rls);
      setPosture(post);
      setLoadError(null);
    } catch (e) {
      setLoadError(e instanceof Error ? e : new Error("Unknown error"));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  async function handleApply(framework: string) {
    setActionLoading(framework);
    try {
      await compliance.apply(framework);
      await loadData();
    } catch (e) {
      failed(`The ${framework} pack was not installed`, e);
    } finally {
      setActionLoading(null);
    }
  }

  async function handleRemove(framework: string) {
    setActionLoading(framework);
    try {
      await compliance.remove(framework);
      await loadData();
    } catch (e) {
      failed(`The ${framework} pack was not removed`, e);
    } finally {
      setActionLoading(null);
    }
  }

  async function handleReport(framework: string) {
    setSelectedFramework(framework);
    try {
      const r = await compliance.report(framework);
      setReport(r);
    } catch (e) {
      failed("Couldn't load the report", e);
    }
  }

  async function handleDownloadEvidenceBundle(framework: string) {
    try {
      const bundle = await complianceExtended.exportBundle(framework);
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `Compliance_Evidence_Bundle_${framework}.json`;
      a.click();
    } catch (e) {
      failed("Couldn't export the evidence", e);
    }
  }

  const installedNames = new Set(installed.map((i) => i.framework));

  if (loading) {
    return (
      <div className="flex items-center justify-center h-96">
        <div className="h-6 w-6 animate-spin rounded-full border-2 border-border border-t-accent" />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <Header
        title="Compliance Rule Packs"
        description="Rules for personal and payment data that regulations ask you to protect (RBI, DPDP, HIPAA, PCI-DSS, GDPR, CCPA). A pack checks the messages of your agents. It doesn't make a company compliant on its own."
        action={
          installed.length > 0 && (
            <Button
              variant="outline"
              size="sm"
              onClick={() => installed.forEach((pack) => handleDownloadEvidenceBundle(pack.framework))}
              className="flex items-center gap-1.5 font-mono text-xs"
            >
              <Download size={14} /> Export Audit Package
            </Button>
          )
        }
      />

      <LoadError error={loadError} />

      {/* Top Posture Overview Cards */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <Card className="material-base">
          <CardContent className="p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-ink-muted">Overall Posture Index</span>
              <ShieldCheck size={16} className="text-emerald-400" />
            </div>
            <div className="mt-3">
              <div className="text-3xl font-bold font-mono text-emerald-400">
                {posture?.overall_compliance_score != null && installed.length ? `${posture.overall_compliance_score}%` : "–"}
              </div>
              <p className="mt-1 text-xs text-ink-muted">
                {installed.length
                  ? `Average of ${installed.length} installed ${installed.length === 1 ? "pack" : "packs"}. Every unresolved finding costs a pack 5 points.`
                  : "Install a pack to get a score."}
              </p>
            </div>
          </CardContent>
        </Card>

        <Card className="material-base">
          <CardContent className="p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-ink-muted">Active Compliance Rules</span>
              <Layers size={16} className="text-accent" />
            </div>
            <div className="mt-3">
              <div className="text-3xl font-bold font-mono text-ink-primary">
                {rules.length}
              </div>
              <p className="mt-1 text-xs text-ink-muted">
                From the installed packs.
              </p>
            </div>
          </CardContent>
        </Card>

        <Card className="material-base">
          <CardContent className="p-5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium text-ink-muted">Evidence Export</span>
              <Download size={16} className="text-indigo-400" />
            </div>
            <div className="mt-3">
              <div className="text-sm font-semibold text-ink-primary">
                JSON Download
              </div>
              <p className="mt-1 text-xs text-ink-muted">
                Active rules, up to 100 findings and up to 100 audit log entries.
              </p>
            </div>
          </CardContent>
        </Card>
      </div>

      {/* Framework Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {Object.entries(available).map(([framework, info]) => {
          const isInstalled = installedNames.has(framework);
          const meta = FRAMEWORK_LABELS[framework] || { name: framework, flag: "🌐", desc: "" };
          const fwPosture = posture?.frameworks?.[framework];
          const isLoading = actionLoading === framework;

          return (
            <Card
              key={framework}
              className={`material-base border transition-all ${
                isInstalled
                  ? "border-accent/40 bg-accent/5 shadow-sm"
                  : "border-hairline hover:border-hairline-strong"
              }`}
            >
              <CardContent className="p-5 space-y-3">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <span className="text-xl">{meta.flag}</span>
                    <div>
                      <h3 className="text-sm font-bold text-ink-primary">{framework}</h3>
                      <p className="text-[11px] text-ink-muted">{meta.name}</p>
                    </div>
                  </div>
                  {isInstalled ? (
                    <Badge variant="success" className="text-[10px] uppercase font-mono">
                      {fwPosture ? `${fwPosture.score}%` : "ACTIVE"}
                    </Badge>
                  ) : (
                    <Badge variant="outline" className="text-[10px] uppercase font-mono">
                      AVAILABLE
                    </Badge>
                  )}
                </div>

                <p className="text-xs text-ink-muted leading-relaxed min-h-[32px]">
                  {meta.desc}
                </p>

                <div className="flex items-center justify-between text-xs text-ink-muted font-mono pt-2 border-t border-hairline">
                  <span>{info.rules_count} Guardrail Rules</span>
                  {isInstalled && (
                    <span className="text-emerald-400 font-semibold">
                      {fwPosture ? `${fwPosture.controls_passing}/${fwPosture.controls_total} Controls` : "0 Violations"}
                    </span>
                  )}
                </div>

                <div className="flex items-center gap-2 pt-2">
                  {isInstalled ? (
                    <>
                      <Button
                        variant="outline"
                        size="xs"
                        onClick={() => handleReport(framework)}
                        className="flex-1"
                      >
                        Inspect Report
                      </Button>
                      <Button
                        variant="outline"
                        size="xs"
                        onClick={() => handleDownloadEvidenceBundle(framework)}
                        className="text-xs"
                      >
                        <Download size={12} />
                      </Button>
                      <Button
                        variant="ghost"
                        size="xs"
                        disabled={isLoading}
                        onClick={() => handleRemove(framework)}
                        className="text-xs text-rose-400 hover:bg-rose-500/10"
                      >
                        Remove
                      </Button>
                    </>
                  ) : (
                    <Button
                      variant="default"
                      size="xs"
                      disabled={isLoading}
                      onClick={() => handleApply(framework)}
                      className="w-full"
                    >
                      {isLoading ? "Installing..." : "Install Framework Pack"}
                    </Button>
                  )}
                </div>
              </CardContent>
            </Card>
          );
        })}
      </div>

      {/* Compliance Report Modal/Section */}
      {report && selectedFramework && (
        <Card className="material-base p-6 space-y-4">
          <div className="flex items-center justify-between border-b border-hairline pb-3">
            <div className="flex items-center gap-2">
              <ScrollText size={18} className="text-accent" />
              <h2 className="text-base font-bold text-ink-primary">
                {selectedFramework} Compliance Audit Report
              </h2>
            </div>
            <Button
              variant="outline"
              size="xs"
              onClick={() => handleDownloadEvidenceBundle(selectedFramework)}
              className="flex items-center gap-1.5"
            >
              <Download size={13} />
              <span>Download Evidence Package</span>
            </Button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="rounded-xl bg-surface-elevated p-4 text-center border border-hairline">
              <div className="text-2xl font-bold font-mono text-ink-primary">
                {report.summary.total_framework_violations}
              </div>
              <div className="text-xs text-ink-muted">Findings for This Framework</div>
            </div>
            <div className="rounded-xl bg-surface-elevated p-4 text-center border border-hairline">
              <div className="text-2xl font-bold font-mono text-ink-primary">
                {report.summary.total_framework_violations === 0 ? "Nothing" : "To Review"}
              </div>
              <div className="text-xs text-ink-muted">Status</div>
            </div>
            <div className="rounded-xl bg-surface-elevated p-4 text-center border border-hairline">
              <div className="text-2xl font-bold font-mono text-ink-primary">
                {report.summary.total_soc_alerts}
              </div>
              <div className="text-xs text-ink-muted">Correlated SOC Alerts</div>
            </div>
          </div>
        </Card>
      )}

      {/* Active Rules List */}
      {rules.length > 0 && (
        <Card className="material-base overflow-hidden">
          <CardHeader className="border-b border-hairline pb-4 bg-surface-elevated/40">
            <CardTitle className="text-base font-semibold text-ink-primary flex items-center justify-between">
              <span>Installed Compliance Guardrails ({rules.length})</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="p-0">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs border-collapse">
                <thead>
                  <tr className="border-b border-hairline bg-surface-elevated/20 text-ink-muted font-medium">
                    <th className="py-3 px-4">Framework</th>
                    <th className="py-3 px-4">Guardrail Name</th>
                    <th className="py-3 px-4">Action</th>
                    <th className="py-3 px-4">Priority</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-hairline font-mono text-[11px]">
                  {rules.map((rule) => (
                    <tr key={rule.id} className="hover:bg-surface-elevated/30 transition-colors">
                      <td className="py-2.5 px-4">
                        <Badge variant="outline" className="text-[10px] text-accent border-accent/30">
                          {rule.framework_tag}
                        </Badge>
                      </td>
                      <td className="py-2.5 px-4 font-sans font-semibold text-ink-primary text-xs">
                        {rule.name}
                      </td>
                      <td className="py-2.5 px-4">
                        <Badge variant={rule.action === "block" ? "destructive" : "warning"}>
                          {rule.action.toUpperCase()}
                        </Badge>
                      </td>
                      <td className="py-2.5 px-4 text-ink-muted">#{rule.priority}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
