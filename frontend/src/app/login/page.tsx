"use client";

import { useState, Suspense, type FormEvent } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import Link from "next/link";
import Image from "next/image";
import { auth, signInWithKey } from "@/lib/api";
import { useToast } from "@/components/ui/toast";
import { ShieldAlert, ArrowRight, KeyRound, UserPlus, TestTube2, ArrowLeft, Lock } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Card } from "@/components/ui/card";
import { motion } from "framer-motion";

type Tab = "signin" | "register" | "apikey";

const DEMO_ROLES = [
  { email: "admin@a2afirewall.dev", label: "Admin (Full Demo)", desc: "Enterprise • All features unlocked", isPrimary: true },
  { email: "auditor@a2afirewall.dev", label: "Auditor", desc: "Team tier • Own workspace" },
  { email: "trial@a2afirewall.dev", label: "Trial", desc: "Pro tier • Standard bounds" },
  { email: "traffic@a2afirewall.dev", label: "Traffic", desc: "Gateway • Agent mesh" },
];

function LoginFormContent() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const nextUrl = searchParams.get("next") || "/dashboard";
  const { toast } = useToast();
  const [tab, setTab] = useState<Tab>("signin");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [name, setName] = useState("");
  const [apiKeyInput, setApiKeyInput] = useState("");
  const [loading, setLoading] = useState(false);

  async function handleSignIn(e: FormEvent) {
    e.preventDefault();
    setLoading(true);
    try {
      const res = await auth.login(email, password || undefined);
      toast({
        title: "Authenticated",
        description: res.account?.email ?? res.admin_email,
        variant: "success",
      });
      if (res.key_replaced) {
        toast({
          title: "Your workspace key was replaced",
          description:
            "The old one was given out at every sign-in. Scripts that used it need a new key from the API Keys page. This happens only once.",
          variant: "warning",
          duration: 30000,
        });
      }
      router.push(nextUrl);
    } catch (err) {
      toast({
        title: "Authentication Failed",
        description: err instanceof Error ? err.message : "Unknown error",
        variant: "error",
      });
    } finally {
      setLoading(false);
    }
  }

  async function handleRegister(e: FormEvent) {
    e.preventDefault();
    setLoading(true);
    try {
      const res = await auth.register({ workspace_name: name, email, password });
      toast({
        title: "Workspace Provisioned (Free Tier)",
        description: res.admin_email,
        variant: "success",
      });
      router.push(nextUrl);
    } catch (err) {
      toast({
        title: "Registration Failed",
        description: err instanceof Error ? err.message : "Unknown error",
        variant: "error",
      });
    } finally {
      setLoading(false);
    }
  }

  function handleApiKey(e: FormEvent) {
    e.preventDefault();
    if (apiKeyInput.trim()) {
      signInWithKey(apiKeyInput.trim());
      toast({ title: "API Key Connected", variant: "success" });
      router.push(nextUrl);
    }
  }

  async function handleDemoRole(demoEmail: string) {
    setLoading(true);
    try {
      const res = await auth.login(demoEmail);
      toast({
        title: demoEmail === "admin@a2afirewall.dev" ? "Admin Access Granted" : "Demo Persona Granted",
        description: `${res.admin_email} — ${(res.account?.tier || "Enterprise").toUpperCase()} Tier`,
        variant: "success",
      });
      router.push(nextUrl);
    } catch (err) {
      toast({
        title: "Demo Login Failed",
        description: err instanceof Error ? err.message : "Unknown error",
        variant: "error",
      });
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen bg-bg-base text-ink-primary flex flex-col">
      <header className="material-soft border-b border-hairline bg-surface/70">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between px-6">
          <Link
            href="/"
            className="flex items-center gap-1.5 text-[13px] text-ink-muted hover:text-ink-primary transition-colors font-mono"
          >
            <ArrowLeft size={14} />
            Back to Home
          </Link>
          <div className="flex items-center gap-2.5">
            <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-allow/10 border border-allow/25 p-1 glow-allow shadow-sm">
              <Image
                src="/a2a-logo.png"
                alt="A2A Logo"
                width={28}
                height={28}
                className="object-contain"
              />
            </div>
            <span className="text-[14px] font-bold tracking-tight text-ink-primary">A2A Firewall</span>
          </div>
        </div>
      </header>

      <main className="flex-1 flex items-center justify-center px-6 py-16">
        <div className="w-full max-w-md">
          <div className="text-center mb-8">
            <div className="eyebrow mb-2">SOC Authentication</div>
            <h1 className="text-[24px] font-bold tracking-tight text-ink-primary">
              Access Governance Mesh
            </h1>
            <p className="mt-1.5 text-[13px] text-ink-muted">
              Authenticate with your workspace administrator credentials or bearer key.
            </p>
          </div>

          {/* Mode Switcher Tabs */}
          <div className="mb-4 flex gap-1 rounded-xl border border-hairline bg-surface p-1">
            {([
              { id: "signin", label: "Sign In", icon: ArrowRight },
              { id: "register", label: "Provision", icon: UserPlus },
              { id: "apikey", label: "API Key", icon: KeyRound },
            ] as const).map((t) => {
              const active = tab === t.id;
              return (
                <button
                  key={t.id}
                  onClick={() => setTab(t.id)}
                  className={`flex flex-1 items-center justify-center gap-1.5 rounded-lg px-3 py-2 text-[12px] font-medium transition-all ${
                    active
                      ? "bg-surface-elevated text-ink-primary border border-hairline-strong shadow-sm font-semibold"
                      : "text-ink-muted hover:text-ink-primary border border-transparent"
                  }`}
                >
                  <t.icon size={13} />
                  {t.label}
                </button>
              );
            })}
          </div>

          {/* Showcase Credentials Callout */}
          <div className="mb-4 rounded-xl border border-accent/30 bg-accent/10 p-3.5 text-[12px]">
            <div className="flex items-center justify-between mb-1.5">
              <span className="font-semibold text-ink-primary flex items-center gap-1.5">
                <Lock size={13} className="text-accent" />
                Live Showcase Admin Credential
              </span>
              <span className="font-mono text-[10px] text-accent uppercase font-bold tracking-wider rounded bg-accent/20 px-1.5 py-0.5">
                Full Enterprise
              </span>
            </div>
            <div className="font-mono text-[11.5px] text-ink-secondary space-y-1">
              <div>Email: <span className="text-accent font-semibold selection:bg-accent/30">admin@a2afirewall.dev</span></div>
              <div>Password: <span className="text-accent font-semibold selection:bg-accent/30">admin12345</span> <span className="text-ink-muted">(or click Admin below)</span></div>
            </div>
          </div>

          <div className="material-panel rounded-2xl p-6 shadow-popover">
            {tab === "signin" && (
              <form onSubmit={handleSignIn} className="space-y-4">
                <Input
                  label="Administrator / User Email"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="admin@enterprise.com or you@company.com"
                  required
                />
                <Input
                  label="Password"
                  type="password"
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter your password"
                  required
                />
                <Button
                  type="submit"
                  disabled={loading || !email || !password}
                  className="w-full font-mono text-[13px]"
                >
                  {loading ? "Authenticating..." : "Sign In to Workspace"}
                </Button>
                <p className="text-[11.5px] text-center text-ink-muted">
                  New users are automatically granted a Free Tier workspace. Upgrade anytime from Billing.
                </p>
              </form>
            )}

            {tab === "register" && (
              <form onSubmit={handleRegister} className="space-y-4">
                <Input
                  label="Workspace Name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="production-mesh"
                  required
                />
                <Input
                  label="Administrator Email"
                  type="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="admin@enterprise.com"
                  required
                />
                <Input
                  label="Password"
                  type="password"
                  autoComplete="new-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  minLength={8}
                  hint="At least 8 characters"
                  required
                />
                <Button
                  type="submit"
                  disabled={loading || !name || !email || password.length < 8}
                  className="w-full font-mono text-[13px]"
                >
                  {loading ? "Provisioning..." : "Provision Free Tier Workspace"}
                </Button>
              </form>
            )}

            {tab === "apikey" && (
              <form onSubmit={handleApiKey} className="space-y-4">
                <Input
                  label="Workspace or API key"
                  value={apiKeyInput}
                  onChange={(e) => setApiKeyInput(e.target.value)}
                  placeholder="ws_... or a2a_sk_..."
                  required
                />
                <Button
                  type="submit"
                  disabled={!apiKeyInput.trim()}
                  className="w-full font-mono text-[13px]"
                >
                  Connect Key
                </Button>
              </form>
            )}
          </div>

          {/* Quick Demo Access */}
          <div className="mt-6">
            <div className="flex items-center justify-between mb-2.5">
              <span className="eyebrow">Demo Persona One-Click Access</span>
              <span className="text-[11px] font-mono text-accent font-semibold">100% UNRESTRICTED DEMO</span>
            </div>
            <div className="grid grid-cols-2 gap-2">
              {DEMO_ROLES.map((r) => (
                <button
                  key={r.email}
                  onClick={() => handleDemoRole(r.email)}
                  disabled={loading}
                  className={`flex items-center gap-2.5 rounded-xl border px-3 py-2.5 text-left text-[12px] transition-all hover:scale-[1.01] active:scale-[0.99] disabled:opacity-40 ${
                    r.isPrimary
                      ? "border-accent/60 bg-accent/10 shadow-sm hover:border-accent hover:bg-accent/15"
                      : "border-hairline bg-surface hover:border-hairline-strong hover:bg-surface-elevated"
                  }`}
                >
                  <TestTube2 size={16} className={r.isPrimary ? "shrink-0 text-accent font-bold" : "shrink-0 text-ink-muted"} />
                  <div className="min-w-0">
                    <div className="font-semibold text-ink-primary flex items-center gap-1.5">
                      <span>{r.label}</span>
                      {r.isPrimary && (
                        <span className="rounded bg-accent/20 px-1 py-0.2 text-[9.5px] font-mono font-bold text-accent uppercase">
                          Demo
                        </span>
                      )}
                    </div>
                    <div className="truncate text-ink-muted text-[11px] font-mono">{r.desc}</div>
                  </div>
                </button>
              ))}
            </div>
          </div>
        </div>
      </main>
    </div>
  );
}

export default function LoginPage() {
  return (
    <Suspense
      fallback={
        <div className="min-h-screen bg-bg-base flex items-center justify-center">
          <div className="h-6 w-6 animate-spin rounded-full border-2 border-hairline border-t-accent" />
        </div>
      }
    >
      <LoginFormContent />
    </Suspense>
  );
}
