import { Suspense } from "react";
import { connection } from "next/server";
import { redirect } from "next/navigation";
import { auth } from "@clerk/nextjs/server";
import { AuthShell } from "@/components/auth-shell";
import { SignUpForm } from "@/components/auth-forms";
import { safeReturnUrl } from "@/lib/return-url";

// Clerk reads the request, so render this route at request time.
async function RequestTime() {
  await connection();
  return null;
}

/** Signed in already: return to the run that asked for authentication. */
async function Guard({ destination }: { destination: Promise<string> }) {
  const { userId } = await auth();
  if (userId) redirect(await destination);
  return null;
}

export default function AuthPage({ searchParams }: PageProps<"/sign-up/[[...sign-up]]">) {
  const destination = searchParams.then((params) =>
    safeReturnUrl(typeof params.returnUrl === "string" ? params.returnUrl : null),
  );
  return (
    <AuthShell title="Create a proofpatch account">
      <Suspense>
        <Guard destination={destination} />
      </Suspense>
      <Suspense>
        <SignUpForm />
      </Suspense>
      <Suspense fallback={null}>
        <RequestTime />
      </Suspense>
    </AuthShell>
  );
}
