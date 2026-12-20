"use client";

import { useState, useSyncExternalStore } from "react";

const ALT =
  "Log-scale chart of what security testing costs: a traditional pentest $4,000 per assessment, a web testing toolkit $499 per user per year, a paid code scanner from $30 per developer per month, and proofpatch under $0.01 in model spend per run on a small app.";

const REDUCED = "(prefers-reduced-motion: reduce)";

// Light and dark artwork: the GIF loops; the PNG is its final frame for Stop and reduced motion.
const ART = {
  light: { gif: "/images/proofpatch-cost-comparison.gif", still: "/images/proofpatch-cost-comparison-final.png" },
  dark: { gif: "/images/proofpatch-cost-comparison-dark.gif", still: "/images/proofpatch-cost-comparison-dark-final.png" },
} as const;

function subscribeReduced(onChange: () => void) {
  const mq = window.matchMedia(REDUCED);
  mq.addEventListener("change", onChange);
  return () => mq.removeEventListener("change", onChange);
}
const prefersReduced = () => window.matchMedia(REDUCED).matches;
const noop = () => () => {};

/**
 * The looping price chart (a GIF), with a way to stop it (WCAG 2.2.2: motion that repeats on its
 * own needs pause, stop or hide). Stopped, it shows the GIF's final frame.
 *
 * Both themes' artwork is rendered and the root `.dark` class picks one (Tailwind's dark: variant),
 * so the right artwork shows from the first paint whether dark comes from the system or the
 * stored header-toggle choice, before or after hydration. Hidden images are lazy, so only the
 * visible theme's GIF is fetched. The Stop/Play control appears once JavaScript is running.
 */
export function CostChart() {
  const [playing, setPlaying] = useState(true);
  const reduced = useSyncExternalStore(subscribeReduced, prefersReduced, () => false);
  // true after hydration: the server snapshot is false, so the control is not in the static HTML
  const mounted = useSyncExternalStore(noop, () => true, () => false);
  const stopped = !playing;

  return (
    <div className="flex flex-col gap-2">
      {(["light", "dark"] as const).map((theme) => (
        <div key={theme} className={theme === "dark" ? "hidden dark:block" : "dark:hidden"}>
          <picture>
            <source media="(prefers-reduced-motion: reduce)" srcSet={ART[theme].still} />
            {/* key remounts the img, so Play restarts the GIF from the top */}
            {/* eslint-disable-next-line @next/next/no-img-element -- an animated GIF or its still; next/image would not help */}
            <img
              key={stopped ? "still" : "gif"}
              src={stopped ? ART[theme].still : ART[theme].gif}
              width={1600}
              height={709}
              loading="lazy"
              decoding="async"
              className="block h-auto w-full select-none"
              alt={ALT}
            />
          </picture>
        </div>
      ))}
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
