"use client";

import { useEffect, useState } from "react";

const ALT =
  "Log-scale chart of what security testing costs: a traditional pentest $4,000 per assessment, a web testing toolkit $499 per user per year, a paid code scanner from $30 per developer per month, and proofpatch under $0.01 in model spend per run on a small app.";

/**
 * The looping price chart (a GIF), with a way to stop it (WCAG 2.2.2: motion that repeats on its
 * own needs pause, stop or hide). Stopped, it shows the GIF's final frame. Visitors who prefer
 * reduced motion get the still from the start and no control.
 */
export function CostChart() {
  const [playing, setPlaying] = useState(true);
  const [reduced, setReduced] = useState(false);

  useEffect(() => {
    const mq = window.matchMedia("(prefers-reduced-motion: reduce)");
    const sync = () => setReduced(mq.matches);
    sync();
    mq.addEventListener("change", sync);
    return () => mq.removeEventListener("change", sync);
  }, []);

  const still = reduced || !playing;
  return (
    <div className="flex flex-col gap-2">
      {/* key remounts the <img>, so Play restarts the GIF from the top */}
      {/* eslint-disable-next-line @next/next/no-img-element -- an animated GIF / its still; next/image would not help */}
      <img
        key={still ? "still" : "gif"}
        src={still ? "/images/proofpatch-cost-comparison-final.png" : "/images/proofpatch-cost-comparison.gif"}
        width={1600}
        height={709}
        loading="lazy"
        decoding="async"
        className="block h-auto w-full select-none"
        alt={ALT}
      />
      {!reduced && (
        <div className="flex justify-end">
          <button
            type="button"
            onClick={() => setPlaying((p) => !p)}
            aria-pressed={!playing}
            className="cursor-pointer font-mono text-[11px] text-muted-foreground underline-offset-2 transition-colors hover:text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
          >
            {playing ? "Stop chart" : "Play chart"}
          </button>
        </div>
      )}
    </div>
  );
}
