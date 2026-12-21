import { SignUp } from "@clerk/nextjs";
import { Suspense } from "react";
import { AuthShell } from "@/components/auth-shell";

export default function SignUpPage() {
  return (
    <AuthShell title="Create a proofpatch account">
      <Suspense>
        <SignUp />
      </Suspense>
    </AuthShell>
  );
}
