import { REPO_URL, SITE_TAGLINE } from "@/lib/site";

const LINKS: { label: string; href: string; external?: boolean }[] = [
  { label: "Docs", href: `${REPO_URL}#readme`, external: true },
  { label: "Ledger", href: "#saved" },
  { label: "Trust", href: `${REPO_URL}/blob/main/SECURITY.md`, external: true },
  { label: "Source on GitHub", href: REPO_URL, external: true },
];

/**
 * Site footer from the redesign artifact: a line of links over the wordmark set as large as
 * the column allows. The wordmark follows the theme's ink.
 */
export function SiteFooter() {
  return (
    <footer className="mt-0">
      <div className="flex flex-wrap justify-between gap-8 border-t border-hairline pt-8 text-sm">
        <span className="text-quiet">{SITE_TAGLINE}</span>
        <nav aria-label="Footer" className="flex flex-wrap gap-6">
          {LINKS.map((l) => (
            <a
              key={l.label}
              href={l.href}
              {...(l.external ? { target: "_blank", rel: "noreferrer" } : {})}
              className="text-ink transition-colors hover:text-signal focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
            >
              {l.label}
            </a>
          ))}
        </nav>
      </div>
      <svg viewBox="0 0 1000 156" aria-hidden focusable="false" className="mt-12 block h-auto w-full text-ink">
        <text
          x="0"
          y="128"
          textLength="1000"
          lengthAdjust="spacingAndGlyphs"
          fill="currentColor"
          className="font-heading"
          style={{ fontSize: 178, fontWeight: 600, letterSpacing: "-0.04em" }}
        >
          proofpatch
        </text>
      </svg>
    </footer>
  );
}
