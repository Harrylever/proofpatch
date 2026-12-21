"use client";

import { useRouter } from "next/navigation";
import { HandleSSOCallback } from "@clerk/nextjs";
import { AuthShell } from "@/components/auth-shell";

/** Where GitHub and Google sign-in land before Clerk finishes the session. */
export default function SSOCallbackPage() {
  const router = useRouter();
  return (
    <AuthShell title="Signing you in">
      <div className="w-full max-w-[420px] bg-card p-10 text-center text-[15px] text-quiet shadow-panel">
        Finishing sign-in…
        <HandleSSOCallback
          navigateToApp={({ decorateUrl }) => {
            const url = decorateUrl("/");
            if (url.startsWith("http")) window.location.href = url;
            else router.push(url);
          }}
          navigateToSignIn={() => router.push("/sign-in")}
          navigateToSignUp={() => router.push("/sign-up")}
        />
      </div>
    </AuthShell>
  );
}
