import { Suspense } from "react";
import { connection } from "next/server";
import { AuthShell } from "@/components/auth-shell";
import { SignInForm } from "@/components/auth-forms";

// Clerk reads the request, so render this route at request time.
async function RequestTime() {
  await connection();
  return null;
}

export default function SignInPage() {
  return (
    <AuthShell title="Sign in to proofpatch">
      <Suspense>
        <SignInForm />
      </Suspense>
      <Suspense fallback={null}>
        <RequestTime />
      </Suspense>
    </AuthShell>
  );
}
