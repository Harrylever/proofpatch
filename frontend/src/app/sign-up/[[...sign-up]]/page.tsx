import { Suspense } from "react";
import { connection } from "next/server";
import { redirect } from "next/navigation";
import { auth } from "@clerk/nextjs/server";
import { SignUp } from "@clerk/nextjs";
import { AuthShell } from "@/components/auth-shell";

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

export default function SignUpPage() {
  return (
    <AuthShell title="Create a proofpatch account">
      <Suspense>
        <Guard />
      </Suspense>
      <Suspense>
        <SignUp />
      </Suspense>
      <Suspense fallback={null}>
        <RequestTime />
      </Suspense>
    </AuthShell>
  );
}
