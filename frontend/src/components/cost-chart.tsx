"use client";

import { useState, useSyncExternalStore } from "react";

const ALT =
  "Log-scale chart of what security testing costs: a traditional pentest $4,000 per assessment, a web testing toolkit $499 per user per year, a paid code scanner from $30 per developer per month, and proofpatch under $0.01 in model spend per run on a small app.";

const REDUCED = "(prefers-reduced-motion: reduce)";

// Light and dark artwork: the GIF loops; the PNG is its final frame for Stop and reduced motion.
const ART = {
  light: { gif: "/images/proofpatch-cost-comparison.gif", still: "/images/proofpatch-cost-comparison-final.png" },
  dark: { gif: "/images/proofpatch-cost-comparison-dark.gif", still: "/images/proofpatch-cost-comparison-dark-final.png" },
};

function subscribeReduced(onChange: () => void) {
  const mq = window.matchMedia(REDUCED);
  mq.addEventListener("change", onChange);
  return () => mq.removeEventListener("change", onChange);
}
const prefersReduced = () => window.matchMedia(REDUCED).matches;

/** The site's dark theme is the .dark class on <html> (system or the header toggle), set before paint. */
function subscribeDark(onChange: () => void) {
  const mo = new MutationObserver(onChange);
  mo.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });
  const mq = window.matchMedia("(prefers-color-scheme: dark)");
  mq.addEventListener("change", onChange);
  return () => {
    mo.disconnect();
    mq.removeEventListener("change", onChange);
  };
}
const isDark = () => document.documentElement.classList.contains("dark");

const noop = () => () => {};

/**
 * The looping price chart (a GIF), with a way to stop it (WCAG 2.2.2: motion that repeats on its
 * own needs pause, stop or hide). Stopped, it shows the GIF's final frame.
 *
 * Before JavaScript runs, a <picture> picks the artwork from the media queries alone (dark theme,
 * reduced motion). Once hydrated, the src follows the .dark class, so the header's theme toggle
 * swaps the artwork too, and the Stop/Play control appears.
 */
export function CostChart() {
  const [playing, setPlaying] = useState(true);
  const reduced = useSyncExternalStore(subscribeReduced, prefersReduced, () => false);
  const dark = useSyncExternalStore(subscribeDark, isDark, () => false);
  // true after hydration: the server snapshot is false, so the control is not in the static HTML
  const mounted = useSyncExternalStore(noop, () => true, () => false);

  const stopped = !playing;
  const src = ART[dark ? "dark" : "light"][stopped || reduced ? "still" : "gif"];

  return (
    <div className="flex flex-col gap-2">
      {mounted ? (
        // key remounts the img, so Play restarts the GIF from the top and a theme swap reloads cleanly
        // eslint-disable-next-line @next/next/no-img-element -- an animated GIF or its still; next/image would not help
        <img
          key={src}
          src={src}
          width={1600}
          height={709}
          decoding="async"
          className="block h-auto w-full select-none"
          alt={ALT}
        />
      ) : (
        <picture>
          <source media="(prefers-reduced-motion: reduce) and (prefers-color-scheme: dark)" srcSet={ART.dark.still} />
          <source media="(prefers-reduced-motion: reduce)" srcSet={ART.light.still} />
          <source media="(prefers-color-scheme: dark)" srcSet={ART.dark.gif} />
          <img
            src={ART.light.gif}
            width={1600}
            height={709}
            loading="lazy"
            decoding="async"
            className="block h-auto w-full select-none"
            alt={ALT}
          />
        </picture>
      )}
      {mounted && !reduced && (
        <div className="flex justify-end">
          <button
            type="button"
            onClick={() => setPlaying((p) => !p)}
            className="cursor-pointer font-mono text-[11px] text-muted-foreground underline-offset-2 transition-colors hover:text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
          >
            {playing ? "Stop chart" : "Play chart"}
          </button>
        </div>
      )}
    </div>
  );
}
