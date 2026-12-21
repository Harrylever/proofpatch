"use client";

import { OrganizationSwitcher, UserButton, useClerk, useOrganization, useUser } from "@clerk/nextjs";

/** Signed-in header controls: organization switcher, account label, avatar, and an explicit Sign out. */
export function SignedInControls() {
  const { signOut } = useClerk();
  const { user } = useUser();
  const { organization } = useOrganization();
  const label = organization?.name ?? user?.primaryEmailAddress?.emailAddress ?? user?.fullName ?? "Signed in";

  return (
    <div className="flex items-center gap-3">
      <span className="hidden max-w-[160px] truncate text-[15px] text-[#fbfaf9]/75 xl:inline" title={label}>
        {label}
      </span>
      <OrganizationSwitcher
        hidePersonal
        appearance={{
          variables: {
            colorBackground: "#1e1816",
            colorForeground: "#fbfaf9",
            colorMutedForeground: "#b5aca8",
            colorPrimary: "#1447e6",
          },
        }}
      />
      <UserButton />
      <button
        type="button"
        onClick={() => signOut({ redirectUrl: "/" })}
        className="hidden h-10 items-center border border-[#fbfaf9]/35 px-5 text-[15px] text-[#fbfaf9] transition-colors hover:border-[#fbfaf9] hover:bg-[#fbfaf9] hover:text-ink sm:inline-flex"
      >
        Sign out
      </button>
    </div>
  );
}
