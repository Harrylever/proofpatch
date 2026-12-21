import { Suspense } from "react";
import { connection } from "next/server";
import { AuthShell } from "@/components/auth-shell";
import { SignUpForm } from "@/components/auth-forms";

// Clerk reads the request, so render this route at request time.
async function RequestTime() {
  await connection();
  return null;
}

export default function SignUpPage() {
  return (
    <AuthShell title="Create a proofpatch account">
      <Suspense>
        <SignUpForm />
      </Suspense>
      <Suspense fallback={null}>
        <RequestTime />
      </Suspense>
    </AuthShell>
  );
}
