"use client";

import { useEffect, useState, type FormEvent } from "react";
import { useRouter } from "next/navigation";
import { auth } from "@/lib/api";
import { roleName } from "@/lib/roles";
import type { Invite } from "@/lib/types";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

export default function InvitePage() {
  const router = useRouter();
  const [token, setToken] = useState("");
  const [invite, setInvite] = useState<Invite | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [password, setPassword] = useState("");
  const [joining, setJoining] = useState(false);

  useEffect(() => {
    // The token comes after the #, so it never reaches a server log
    const fromLink = window.location.hash.slice(1);
    setToken(fromLink);
    auth
      .viewInvite(fromLink)
      .then(setInvite)
      .catch((err: Error) => setError(err.message));
  }, []);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setJoining(true);
    setError(null);
    try {
      await auth.acceptInvite({ token, password });
      router.push("/dashboard");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not join the workspace");
      setJoining(false);
    }
  }

  return (
    <main className="min-h-screen bg-bg-base text-ink-primary flex items-center justify-center px-6 py-16">
      <div className="material-panel w-full max-w-md rounded-2xl p-6 shadow-popover space-y-4">
        <h1 className="text-[20px] font-bold tracking-tight">
          {invite ? `Join ${invite.workspace_name}` : "Workspace invite"}
        </h1>

        {!invite && !error && <p className="text-[13px] text-ink-muted">Checking your invite...</p>}
        {error && (
          <p role="alert" className="text-[13px] text-block">
            {error}
          </p>
        )}

        {invite && (
          <form onSubmit={onSubmit} className="space-y-4">
            <p className="text-[13px] text-ink-muted">
              You&apos;re joining as <strong>{roleName(invite.role)}</strong> with{" "}
              <strong>{invite.email}</strong>.{" "}
              {invite.has_account
                ? "You already have an account, so confirm its password."
                : "Choose a password to sign in with."}
            </p>
            <Input
              label="Password"
              type="password"
              autoComplete={invite.has_account ? "current-password" : "new-password"}
              minLength={invite.has_account ? undefined : 8}
              hint={invite.has_account ? undefined : "At least 8 characters"}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
            />
            <Button type="submit" disabled={joining || !password} className="w-full">
              {joining ? "Joining..." : "Join workspace"}
            </Button>
          </form>
        )}
      </div>
    </main>
  );
}
