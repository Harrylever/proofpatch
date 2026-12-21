import Link from "next/link";
import { Mark } from "@/components/logo";

/** Shared frame for the Clerk sign-in and sign-up pages, in the site's cream-and-ink theme. */
export function AuthShell({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="flex min-h-screen flex-col bg-paper text-ink">
      <header className="mx-auto flex w-full max-w-[1120px] items-center justify-between gap-4 px-5 py-6 sm:px-8">
        <Link
          href="/"
          className="inline-flex items-center gap-2.5 font-heading text-xl font-semibold tracking-[-0.03em] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
        >
          <Mark className="size-5" />
          proofpatch
        </Link>
        <Link href="/" className="text-[15px] text-quiet transition-colors hover:text-ink">
          Back to home
        </Link>
      </header>
      <main className="flex flex-1 flex-col items-center justify-center px-5 py-10">
        <h1 className="sr-only">{title}</h1>
        {children}
      </main>
      <footer className="mx-auto w-full max-w-[1120px] px-5 py-6 text-center text-sm text-quiet sm:px-8">
        Same attack. Different ending.
      </footer>
    </div>
  );
}
