import { Suspense } from "react";
import { connection } from "next/server";
import { redirect } from "next/navigation";
import { auth } from "@clerk/nextjs/server";
import { AuthShell } from "@/components/auth-shell";
import { SignInForm } from "@/components/auth-forms";

// Clerk reads the request, so render this route at request time.
async function RequestTime() {
  await connection();
  return null;
}

/** Signed in already: the auth pages send you home. */
async function Guard() {
  const { userId } = await auth();
  if (userId) redirect("/");
  return null;
}

export default function SignInPage() {
  return (
    <AuthShell title="Sign in to proofpatch">
      <Suspense>
        <Guard />
      </Suspense>
      <Suspense>
        <SignInForm />
      </Suspense>
      <Suspense fallback={null}>
        <RequestTime />
      </Suspense>
    </AuthShell>
  );
}
