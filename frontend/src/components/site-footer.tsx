import Link from "next/link";
import { Mark } from "@/components/logo";
import { REPO_URL, SITE_TAGLINE } from "@/lib/site";

const LINKS: { label: string; href: string; external?: boolean }[] = [
  { label: "Docs", href: `${REPO_URL}#readme`, external: true },
  { label: "Ledger", href: "/#saved" },
  { label: "Trust", href: `${REPO_URL}/blob/main/SECURITY.md`, external: true },
  { label: "Source on GitHub", href: REPO_URL, external: true },
];

/* Pixel skyline: a grid of blocks, buildings of different heights with window holes and
   a few antennae — the city (and its data centres) that proofpatch keeps patched. */
const CELL = 8;
const ROWS = 20;
const BUILDINGS: { c: number; w: number; h: number; antenna?: boolean }[] = [
  { c: 0, w: 8, h: 8 },
  { c: 9, w: 6, h: 13, antenna: true },
  { c: 16, w: 9, h: 10 },
  { c: 26, w: 5, h: 16, antenna: true },
  { c: 32, w: 10, h: 7 },
  { c: 43, w: 6, h: 14 },
  { c: 50, w: 8, h: 11 },
  { c: 59, w: 5, h: 17, antenna: true },
  { c: 65, w: 11, h: 9 },
  { c: 77, w: 7, h: 13 },
  { c: 85, w: 9, h: 8 },
  { c: 95, w: 6, h: 15, antenna: true },
  { c: 102, w: 10, h: 10 },
  { c: 113, w: 11, h: 12 },
];
const SKYLINE: { x: number; y: number }[] = [];
for (const b of BUILDINGS) {
  for (let r = 0; r < b.h; r++) {
    for (let i = 0; i < b.w; i++) {
      const edge = i === 0 || i === b.w - 1 || r === 0 || r === b.h - 1;
      // windows: single-cell holes in a checker pattern, away from the walls and roof
      if (!edge && i % 2 === 1 && r % 2 === 1) continue;
      SKYLINE.push({ x: (b.c + i) * CELL, y: (ROWS - 1 - r) * CELL });
    }
  }
  if (b.antenna) SKYLINE.push({ x: (b.c + Math.floor(b.w / 2)) * CELL, y: (ROWS - 1 - b.h) * CELL });
}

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

      {/* The pixel skyline: edge to edge, flush to the bottom, fading out towards it. */}
      <svg
        viewBox={`0 0 1000 ${ROWS * CELL}`}
        aria-hidden
        focusable="false"
        className="mt-6 block h-auto w-full select-none text-quiet opacity-45 [mask-image:linear-gradient(to_bottom,#000_0%,#000_30%,transparent_92%)]"
      >
        {SKYLINE.map((cell, i) => (
          <rect key={i} x={cell.x} y={cell.y} width={CELL - 0.9} height={CELL - 0.9} fill="currentColor" />
        ))}
      </svg>
    </footer>
  );
}
