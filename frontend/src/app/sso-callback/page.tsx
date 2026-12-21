"use client";

import { Suspense } from "react";
import { AuthenticateWithRedirectCallback } from "@clerk/nextjs";
import { AuthShell } from "@/components/auth-shell";

/** Where GitHub and Google sign-in land; Clerk finishes the session and sends the browser home. */
export default function SSOCallbackPage() {
  return (
    <AuthShell title="Signing you in">
      <div className="w-full max-w-[420px] bg-card p-10 text-center text-[15px] text-quiet shadow-panel">
        Finishing sign-in…
        <Suspense>
          <AuthenticateWithRedirectCallback />
        </Suspense>
      </div>
    </AuthShell>
  );
}
