"use client";

import { HandleSSOCallback } from "@clerk/nextjs";
import { AuthShell } from "@/components/auth-shell";

/** Where GitHub and Google sign-in land before Clerk finishes the session. */
export default function SSOCallbackPage() {
  return (
    <AuthShell title="Signing you in">
      <div className="w-full max-w-[420px] bg-card p-10 text-center text-[15px] text-quiet shadow-panel">
        Finishing sign-in…
        <HandleSSOCallback
          navigateToApp={({ decorateUrl }) => {
            // a full load so the header and server pick up the new session
            window.location.href = decorateUrl("/");
          }}
          navigateToSignIn={() => {
            window.location.href = "/sign-in";
          }}
          navigateToSignUp={() => {
            window.location.href = "/sign-up";
          }}
        />
      </div>
    </AuthShell>
  );
}
