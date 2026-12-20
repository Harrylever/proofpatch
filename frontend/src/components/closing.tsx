"use client";

import { buttonVariants } from "@/components/ui/button";

/*
  The closing call to action, on an archival plate in the spirit of a research notebook:
  graph paper with a hand-plotted response curve from the Express demo run
  (gallery/20261215-153057-4432). Before the patch the curve sits high, HTTP 200 with admin
  in the response (exploit red); the dashed line is the two-line patch; after it the same
  request gets HTTP 401 and the curve sits low (fixed green). The curve paths were generated
  once with a little jitter so the line reads as drawn by hand; the grid, ink and labels use
  currentColor so the plate follows the light and dark themes. It is decorative: hidden from
  assistive tech and from reduced-motion and no-JS visitors it is simply a still image.
*/

const PRE = "M 600.0 246.0 C 603.9 245.2 615.6 243.7 623.6 241.2 C 631.7 238.7 640.3 235.6 648.3 231.1 C 656.4 226.5 664.3 221.2 672.1 213.7 C 679.9 206.2 687.9 196.7 695.0 186.0 C 702.2 175.4 708.6 161.7 715.0 149.9 C 721.3 138.0 726.9 123.6 733.1 115.1 C 739.2 106.6 745.5 102.7 751.8 98.7 C 758.2 94.8 763.8 92.7 771.2 91.4 C 778.6 90.1 788.1 90.4 796.3 91.0 C 804.4 91.5 812.0 94.9 820.2 94.8 C 828.3 94.6 837.3 90.0 845.0 90.0 C 852.8 90.0 861.0 94.0 866.8 94.5 C 872.6 95.0 877.8 93.3 880.0 93.0";
const POST = "M 880.0 93.0 C 880.5 102.4 881.6 130.2 883.2 149.2 C 884.8 168.1 886.9 191.5 889.6 206.7 C 892.3 221.9 894.2 233.5 899.3 240.2 C 904.4 246.9 911.8 246.2 920.3 246.7 C 928.8 247.2 938.7 242.9 950.1 243.0 C 961.6 243.1 975.6 247.2 989.0 247.4 C 1002.4 247.5 1017.0 243.9 1030.4 243.8 C 1043.8 243.8 1056.3 247.2 1069.6 247.2 C 1082.8 247.1 1096.5 243.6 1109.9 243.6 C 1123.3 243.5 1143.3 246.4 1150.0 247.0";
const AXIS = "M 560.0 262.0 C 573.4 261.9 613.7 261.6 640.3 261.6 C 666.9 261.6 693.1 262.2 719.7 262.3 C 746.4 262.3 773.3 261.9 800.0 261.9 C 826.8 261.8 853.5 262.0 880.2 261.9 C 907.0 261.8 933.9 261.1 960.5 261.2 C 987.1 261.3 1013.4 262.4 1039.9 262.5 C 1066.4 262.5 1096.3 261.6 1119.7 261.5 C 1143.0 261.4 1169.9 261.9 1180.0 262.0";

export function ClosingCta() {
  return (
    <section
      aria-labelledby="closing-title"
      className="relative mt-24 overflow-hidden bg-muted/60 shadow-card"
    >
      <ClosingPlate />
      <div className="relative flex flex-col items-start gap-6 px-6 py-10 sm:px-10 sm:py-14 lg:max-w-[56%]">
        <div className="flex flex-col gap-2">
          <h2 id="closing-title" className="font-heading text-3xl font-black tracking-[-0.03em] sm:text-4xl">
            Have a repo in mind?
          </h2>
          <p className="max-w-[50ch] text-sm leading-relaxed text-muted-foreground">
            Point proofpatch at a public GitHub repo, or start with one of the demo apps, and see what it can prove.
          </p>
        </div>
        <a href="#run" className={buttonVariants({ size: "lg" })}>
          Run a proof
          <span aria-hidden className="ml-1 font-normal">↗</span>
        </a>
      </div>
      {/* the plate ends where the fix holds: one solid strip of fixed green at the right edge */}
      <div aria-hidden className="absolute inset-y-0 right-0 hidden w-2.5 bg-fixed sm:block" />
    </section>
  );
}

/** The graph-paper plate: a hand-plotted response curve, the patch line, and the figure's labels. */
function ClosingPlate() {
  return (
    <svg
      aria-hidden
      focusable="false"
      viewBox="0 0 1200 320"
      preserveAspectRatio="xMaxYMid slice"
      className="pointer-events-none absolute inset-0 hidden h-full w-full text-foreground [mask-image:linear-gradient(to_right,transparent_34%,black_60%)] sm:block"
    >
      <defs>
        <pattern id="plate-minor" width="16" height="16" patternUnits="userSpaceOnUse">
          <path d="M16 0H0V16" fill="none" stroke="currentColor" strokeOpacity="0.06" strokeWidth="1" />
        </pattern>
        <pattern id="plate-major" width="80" height="80" patternUnits="userSpaceOnUse">
          <path d="M80 0H0V80" fill="none" stroke="currentColor" strokeOpacity="0.12" strokeWidth="1" />
        </pattern>
      </defs>

      <rect width="1200" height="320" fill="url(#plate-minor)" />
      <rect width="1200" height="320" fill="url(#plate-major)" />

      {/* the run, plotted: response before the patch (red), the patch (dashed), after it (green) */}
      <line x1="880" y1="52" x2="880" y2="262" stroke="currentColor" strokeOpacity="0.4" strokeWidth="1.2" strokeDasharray="4 5" />
      <path d={AXIS} fill="none" stroke="currentColor" strokeOpacity="0.45" strokeWidth="1.3" strokeLinecap="round" />
      <path d={PRE} fill="none" stroke="var(--exploit)" strokeOpacity="0.85" strokeWidth="2.4" strokeLinecap="round" />
      <path d={POST} fill="none" stroke="var(--fixed)" strokeOpacity="0.9" strokeWidth="2.4" strokeLinecap="round" />

      <g fill="currentColor" className="font-mono" fontSize="11">
        <text x="560" y="40" fillOpacity="0.5">
          Fig. 1 · POST /login · db.prepare(sql) · server.js:22
        </text>
        <text x="676" y="76" fillOpacity="0.72">
          HTTP 200 · admin in the response
        </text>
        <text x="890" y="62" fillOpacity="0.6">
          patch · +2 −2
        </text>
        <text x="912" y="230" fillOpacity="0.72">
          HTTP 401 · same attack fails
        </text>
        <text x="752" y="282" fillOpacity="0.45" fontSize="10" textAnchor="middle">
          exploit
        </text>
        <text x="1000" y="282" fillOpacity="0.45" fontSize="10" textAnchor="middle">
          re-fire
        </text>
      </g>
    </svg>
  );
}
