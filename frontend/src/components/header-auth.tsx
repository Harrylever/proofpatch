"use client";

import Link from "next/link";
import { SignedInControls } from "@/components/auth-controls";

/**
 * Header auth state, decided on the server (app/page.tsx reads Clerk's auth() from the session
 * cookie) and handed to the client header as a slot, so it never depends on Clerk JS finishing
 * its load before the right control appears.
 */
export function HeaderAuthSlot({ signedIn }: { signedIn: boolean }) {
  if (signedIn) return <SignedInControls />;
  return (
    <Link
      href="/sign-in"
      className="hidden h-10 items-center border border-[#fbfaf9]/35 px-5 text-[15px] text-[#fbfaf9] transition-colors hover:border-[#fbfaf9] hover:bg-[#fbfaf9] hover:text-ink sm:inline-flex"
    >
      Sign in
    </Link>
  );
}
