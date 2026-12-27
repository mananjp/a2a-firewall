"use client";

import type { ReactNode } from "react";
import { usePathname } from "next/navigation";
import { Lock } from "lucide-react";
import { AccessGate, AccessProvider, useAccess } from "@/components/access";
import { EmptyState } from "@/components/ui/empty-state";
import { pagePermission, Sidebar } from "./sidebar";
import { ModeBanner } from "./mode-banner";
import { SetPasswordBanner } from "./set-password-banner";

/** Says so when someone's role does not cover a page, instead of showing a page full of errors. */
function RoleGate({ children }: { children: ReactNode }) {
  const { can } = useAccess();
  if (can(pagePermission(usePathname()))) return <>{children}</>;
  return (
    <EmptyState
      icon={<Lock size={24} />}
      title="Your role doesn't include this page"
      description="Choose another page from the menu, or ask a workspace administrator for access."
    />
  );
}

export function Shell({ children }: { children: ReactNode }) {
  return (
    <AccessProvider>
      <div className="min-h-screen w-full bg-bg-base text-ink-primary">
        <Sidebar />
        <main className="md:ml-[240px] min-h-screen min-w-0">
          <div className="mx-auto max-w-[1340px] px-4 sm:px-8 py-8">
            <AccessGate>
              <ModeBanner />
              <SetPasswordBanner />
              <RoleGate>{children}</RoleGate>
            </AccessGate>
          </div>
        </main>
      </div>
    </AccessProvider>
  );
}
