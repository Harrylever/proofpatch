import Link from "next/link";
import { Mark } from "@/components/logo";
import { FooterSkyline } from "@/components/footer-skyline";
import { REPO_URL, SITE_TAGLINE } from "@/lib/site";

const LINKS: { label: string; href: string; external?: boolean }[] = [
  { label: "Docs", href: "/docs" },
  { label: "FAQ", href: "/#faq" },
  { label: "Ledger", href: "/#saved" },
  { label: "Trust", href: `${REPO_URL}/blob/main/SECURITY.md`, external: true },
  { label: "Source on GitHub", href: REPO_URL, external: true },
];

/**
 * Footer laid out after the reference: tagline and links up top, a hairline, the mark and
 * copyright row, and the wordmark set huge, flush to the bottom edge and fading out.
 * No outer card — it sits directly on the page. Palette, copy and links stay our own.
 */
export function SiteFooter() {
  return (
    <footer className="mt-24 bg-paper">
      <div className="mx-auto max-w-[1120px] px-5 sm:px-8">
        <div className="flex flex-wrap items-start justify-between gap-x-12 gap-y-8">
          <p className="m-0 max-w-[34ch] text-lg leading-[1.6] text-ink">{SITE_TAGLINE}</p>
          <nav aria-label="Footer" className="flex flex-wrap gap-x-10 gap-y-3 text-[15px]">
            {LINKS.map((l) =>
              l.external ? (
                <a
                  key={l.label}
                  href={l.href}
                  target="_blank"
                  rel="noreferrer"
                  className="text-ink transition-colors hover:text-signal focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
                >
                  {l.label} <span aria-hidden className="text-quiet">↗</span>
                </a>
              ) : (
                <Link
                  key={l.label}
                  href={l.href}
                  className="text-ink transition-colors hover:text-signal focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
                >
                  {l.label}
                </Link>
              ),
            )}
          </nav>
        </div>

        <div className="mt-16 flex flex-wrap items-center justify-between gap-4 border-t border-hairline pt-8">
          <span className="inline-flex items-center gap-2.5 font-heading text-xl font-semibold tracking-[-0.03em] text-ink">
            <Mark className="size-4" />
            proofpatch.
          </span>
          <span className="text-sm text-quiet">© 2026 proofpatch. All rights reserved.</span>
        </div>
      </div>

      <FooterSkyline />
    </footer>
  );
}
