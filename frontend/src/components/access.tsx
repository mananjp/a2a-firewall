"use client";

import { createContext, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { useRouter } from "next/navigation";
import { ApiError, auth, clearAuth, SIGN_IN_REFUSED, workspaces } from "@/lib/api";
import type { Me, Workspace } from "@/lib/types";
import { Button } from "@/components/ui/button";

interface AccessValue {
  me: Me | null;
  workspace: Workspace | null;
  /** Why the workspace cannot be opened, if the server refused. */
  refused: string | null;
  /** Whether to offer something. The server checks every request again. */
  can: (permission?: string) => boolean;
}

const AccessContext = createContext<AccessValue>({
  me: null,
  workspace: null,
  refused: null,
  can: () => true,
});

export function useAccess(): AccessValue {
  return useContext(AccessContext);
}

/** Loads who is signed in, which workspace is open, and what they may do in it. */
export function AccessProvider({ children }: { children: ReactNode }) {
  const [me, setMe] = useState<Me | null>(null);
  const [workspace, setWorkspace] = useState<Workspace | null>(null);
  const [refused, setRefused] = useState<string | null>(null);

  useEffect(() => {
    let checking = false; // this request can be refused too, and must not start another check
    async function check() {
      if (checking) return;
      checking = true;
      try {
        setWorkspace(await workspaces.me());
      } catch (err) {
        if (err instanceof ApiError && err.status === 401)
          setRefused("Your sign-in has expired, or the key was replaced.");
        if (err instanceof ApiError && err.status === 403) setRefused(err.message);
      } finally {
        checking = false;
      }
    }
    void check();
    auth.me().then(setMe).catch(() => {}); // API keys have no account
    window.addEventListener(SIGN_IN_REFUSED, check);
    return () => window.removeEventListener(SIGN_IN_REFUSED, check);
  }, []);

  const value = useMemo<AccessValue>(
    () => ({
      me,
      workspace,
      refused,
      can: (permission) =>
        !permission || (workspace?.access?.permissions.includes(permission) ?? true),
    }),
    [me, workspace, refused]
  );

  return <AccessContext.Provider value={value}>{children}</AccessContext.Provider>;
}

/** Replaces the page with one clear message when nothing on it could load. */
export function AccessGate({ children }: { children: ReactNode }) {
  const { refused } = useAccess();
  const router = useRouter();

  if (!refused) return <>{children}</>;
  return (
    <div role="alert" className="mx-auto mt-24 max-w-md text-center space-y-4">
      <h1 className="text-[20px] font-bold text-ink-primary">You can&apos;t open this workspace</h1>
      <p className="text-[13px] text-ink-muted">{refused}</p>
      <Button
        size="sm"
        onClick={() => {
          clearAuth();
          router.push("/login");
        }}
      >
        Sign in again
      </Button>
    </div>
  );
}
