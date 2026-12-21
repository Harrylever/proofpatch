import Link from "next/link";
import { Mark } from "@/components/logo";
import { REPO_URL, SITE_TAGLINE } from "@/lib/site";

const LINKS: { label: string; href: string; external?: boolean }[] = [
  { label: "Docs", href: `${REPO_URL}#readme`, external: true },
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

      {/* The wordmark: edge to edge, flush to the bottom, fading out towards it. */}
      <svg
        viewBox="0 0 1000 192"
        aria-hidden
        focusable="false"
        className="mt-6 block h-auto w-full select-none text-quiet opacity-45 [mask-image:linear-gradient(to_bottom,#000_0%,#000_30%,transparent_92%)]"
      >
        <defs>
          {/* Pixelate: sample the glyphs on a 6-unit grid and thicken each cell into a block. */}
          <filter id="footer-pixelate" x="0" y="0" width="100%" height="100%">
            <feFlood x="3" y="3" width="1" height="1" />
            <feComposite width="6" height="6" />
            <feTile result="grid" />
            <feComposite in="SourceGraphic" in2="grid" operator="in" />
            <feMorphology operator="dilate" radius="2.6" />
          </filter>
        </defs>
        <text
          filter="url(#footer-pixelate)"
          x="0"
          y="196"
          textLength="1000"
          lengthAdjust="spacingAndGlyphs"
          fill="currentColor"
          className="font-heading"
          style={{ fontSize: 214, fontWeight: 600, letterSpacing: "-0.045em" }}
        >
          proofpatch
        </text>
      </svg>
    </footer>
  );
}
