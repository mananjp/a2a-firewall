"use client";

import { useState, type FormEvent } from "react";
import { auth } from "@/lib/api";
import { useAccess } from "@/components/access";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useToast } from "@/components/ui/toast";

/** Asks owners whose account has no password to set one, or they cannot sign in again by email. */
export function SetPasswordBanner() {
  const { toast } = useToast();
  const { me } = useAccess();
  const [done, setDone] = useState(false);
  const [password, setPassword] = useState("");
  const [saving, setSaving] = useState(false);

  // An older server does not say, so only an explicit "no" counts
  const needed = me?.account.provider === "email" && me.account.has_password === false;
  if (done || !needed) return null;

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setSaving(true);
    try {
      const keyReplaced = await auth.setPassword(password);
      setDone(true);
      toast({
        title: "Password set",
        description: keyReplaced
          ? "Your workspace key was replaced too. Update any script that used the old one."
          : undefined,
        variant: "success",
      });
    } catch (err) {
      toast({
        title: "Could not set the password",
        description: err instanceof Error ? err.message : "Unknown error",
        variant: "error",
      });
    } finally {
      setSaving(false);
    }
  }

  return (
    <form
      onSubmit={onSubmit}
      className="mb-6 rounded-lg border border-review/30 bg-review/10 p-4 flex flex-col sm:flex-row sm:items-end gap-3"
    >
      <div className="flex-1 text-[13px] text-ink-primary">
        <strong className="block">Set a password to keep access to this workspace</strong>
        Your account has no password, so you can&apos;t sign in again with your email until you set one.
      </div>
      <div className="sm:w-64">
        <Input
          label="New password"
          type="password"
          autoComplete="new-password"
          minLength={8}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          required
        />
      </div>
      <Button type="submit" size="sm" disabled={saving || password.length < 8}>
        {saving ? "Saving..." : "Set password"}
      </Button>
    </form>
  );
}
