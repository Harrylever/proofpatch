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
      <div
        aria-hidden
        className="mt-12 font-heading text-[clamp(4rem,17vw,15rem)] leading-[0.8] font-black tracking-[-0.06em] text-ink select-none"
      >
        proofpatch
      </div>
    </footer>
  );
}
