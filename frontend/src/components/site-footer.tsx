import { HugeiconsIcon } from "@hugeicons/react";
import { GithubIcon } from "@hugeicons/core-free-icons";
import { REPO_URL, SITE_TAGLINE } from "@/lib/site";

/**
 * Site footer: a line of links, then the wordmark set full-width in a dot screen.
 * The wordmark is SVG text filled with a dot pattern and stretched to exactly the column width,
 * so it stays crisp at any size and follows the theme's ink.
 */
export function SiteFooter() {
  return (
    <footer className="mt-32 border-t border-border">
      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3 py-6 text-sm text-muted-foreground">
        <span>{SITE_TAGLINE}</span>
        <a
          href={REPO_URL}
          target="_blank"
          rel="noreferrer"
          className="inline-flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.1em] transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
        >
          <HugeiconsIcon icon={GithubIcon} size={16} aria-hidden />
          Source on GitHub
        </a>
      </div>

      <svg
        viewBox="0 0 1000 156"
        aria-hidden
        focusable="false"
        className="block h-auto w-full text-foreground"
      >
        <defs>
          <pattern id="footer-dots" width="7" height="7" patternUnits="userSpaceOnUse">
            <circle cx="3.5" cy="3.5" r="1.7" fill="currentColor" />
          </pattern>
        </defs>
        <text
          x="0"
          // Sized so Geist Black sets the word ~1000 units wide with ~127 above the baseline and
          // ~27 below; textLength trims the last few units so it meets both edges exactly.
          y="128"
          textLength="1000"
          lengthAdjust="spacingAndGlyphs"
          fill="url(#footer-dots)"
          className="font-heading"
          style={{ fontSize: 178, fontWeight: 900, letterSpacing: "-0.01em" }}
        >
          proofpatch
        </text>
      </svg>
    </footer>
  );
}
