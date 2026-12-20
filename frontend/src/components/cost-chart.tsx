"use client";

import { useState, useSyncExternalStore } from "react";

const ALT =
  "Log-scale chart of what security testing costs: a traditional pentest $4,000 per assessment, a web testing toolkit $499 per user per year, a paid code scanner from $30 per developer per month, and proofpatch under $0.01 in model spend per run on a small app.";

const REDUCED = "(prefers-reduced-motion: reduce)";

function subscribeReduced(onChange: () => void) {
  const mq = window.matchMedia(REDUCED);
  mq.addEventListener("change", onChange);
  return () => mq.removeEventListener("change", onChange);
}
const prefersReduced = () => window.matchMedia(REDUCED).matches;
const noop = () => () => {};

/**
 * The looping price chart (a GIF), with a way to stop it (WCAG 2.2.2: motion that repeats on its
 * own needs pause, stop or hide). Stopped, it shows the GIF's final frame. The <picture> media
 * query serves that still to reduced-motion visitors from the first byte, before (or without)
 * JavaScript; the Stop/Play control appears only once JavaScript knows the preference.
 */
export function CostChart() {
  const [playing, setPlaying] = useState(true);
  const reduced = useSyncExternalStore(subscribeReduced, prefersReduced, () => false);
  // true after hydration: the server snapshot is false, so the button is not in the static HTML
  const mounted = useSyncExternalStore(noop, () => true, () => false);

  const stopped = !playing;
  return (
    <div className="flex flex-col gap-2">
      <picture>
        <source media="(prefers-reduced-motion: reduce)" srcSet="/images/proofpatch-cost-comparison-final.png" />
        {/* key remounts the img, so Play restarts the GIF from the top */}
        <img
          key={stopped ? "still" : "gif"}
          src={stopped ? "/images/proofpatch-cost-comparison-final.png" : "/images/proofpatch-cost-comparison.gif"}
          width={1600}
          height={709}
          loading="lazy"
          decoding="async"
          className="block h-auto w-full select-none"
          alt={ALT}
        />
      </picture>
      {mounted && !reduced && (
        <div className="flex justify-end">
          <button
            type="button"
            onClick={() => setPlaying((p) => !p)}
            aria-pressed={stopped}
            className="cursor-pointer font-mono text-[11px] text-muted-foreground underline-offset-2 transition-colors hover:text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
          >
            {playing ? "Stop chart" : "Play chart"}
          </button>
        </div>
      )}
    </div>
  );
}
