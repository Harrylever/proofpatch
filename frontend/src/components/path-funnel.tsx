"use client";

import { useEffect, useRef, useState } from "react";
import { usePlayOnView } from "@/components/motion/use-play-on-view";
import { strandPath, useStrands } from "@/components/motion/use-strands";
import { cn } from "@/lib/utils";

/** The 13 scored paths from one full run on OWASP/NodeGoat (gallery/20261218-053059-17ba),
 *  strongest first. Triage marked five paths exploitable; four were fired in the sandbox and
 *  returned a marker proof (on POST /login the model returned no usable attack, so it never
 *  fired), and only the top one was patched and re-attacked. */
type Outcome = "fixed" | "exploited" | "not-proven";
const PATHS: { route: string; via: string; score: number; outcome?: Outcome }[] = [
  { route: "POST /contributions", via: "eval", score: 10, outcome: "fixed" },
  { route: "POST /login", via: "findOne", score: 9, outcome: "not-proven" },
  { route: "GET /allocations/:userId", via: "$where", score: 9, outcome: "exploited" },
  { route: "GET /allocations/:userId", via: "find", score: 9, outcome: "exploited" },
  { route: "POST /signup", via: "findOne", score: 8, outcome: "exploited" },
  { route: "POST /contributions", via: "update", score: 2 },
  { route: "POST /signup", via: "insert", score: 1 },
  { route: "POST /profile", via: "update", score: 1 },
  { route: "POST /contributions", via: "getUserById", score: 1 },
  { route: "POST /benefits", via: "update", score: 1 },
  { route: "GET /allocations/:userId", via: "getUserById", score: 1 },
  { route: "POST /memos", via: "insert", score: 1 },
  { route: "POST /benefits", via: "find", score: 0 },
];

// Only the top paths get a written row; the weak ones stay as faint curves,
// so the eye lands on the curves and the one proven path, not on thirteen lines of text.
const SHOWN = 7;
const REST = PATHS.slice(SHOWN);
const REST_RANGE = `${Math.min(...REST.map((p) => p.score))}–${Math.max(...REST.map((p) => p.score))}`;

const ROW = 36; // px per row; the curves start at each row's centre
const HEIGHT = PATHS.length * ROW;
const MID = HEIGHT / 2;
const W = 400; // svg viewBox width
const STRANDS = PATHS.map((_, i) => ({ y: i * ROW + ROW / 2 }));

/** Strong leads (scored 5+) stay half-lit; weak ones fade back first. */
const strong = (score: number) => score >= 5;

/**
 * Timeline, per path i (0 is the proven one):
 *   rows fade in top to bottom, curves draw towards the single point on the right;
 *   ~2.2s the weak leads dim, ~2.6s the strong-but-unproven ones dim;
 *   2.9s exploited, 3.6s patched, 4.3s re-attacked: the proven path turns from red to green.
 */
function timing(i: number) {
  if (i === 0) return { d: 0, d2: 4.3 };
  const score = PATHS[i].score;
  // strong leads dim last, so the eye lands on them just before the proof resolves
  const d2 = strong(score) ? 2.56 + (i - 1) * 0.06 : 2.2 + (i - 5) * 0.06;
  return { d: i * 0.05, d2 };
}

const vars = (d: number, d2?: number) =>
  ({ "--d": `${d}s`, ...(d2 !== undefined && { "--d2": `${d2}s` }) }) as React.CSSProperties;

export function PathFunnel() {
  const root = usePlayOnView<HTMLElement>();
  const top = PATHS[0];
  const { svg, paths } = useStrands({ strands: STRANDS, mid: MID, width: W, height: HEIGHT, row: ROW });
  // the weak leads open from their summary line; clicking any of them folds them back
  const [expanded, setExpanded] = useState(false);
  const [hovered, setHovered] = useState<number | null>(null);
  // The toggled button is removed, so focus moves to the surviving control: the first weak
  // lead after expanding, the summary line after collapsing.
  const summaryRef = useRef<HTMLButtonElement>(null);
  const firstWeakRef = useRef<HTMLButtonElement>(null);
  const moveFocus = useRef<"summary" | "first" | null>(null);
  useEffect(() => {
    if (moveFocus.current === "first") firstWeakRef.current?.focus();
    if (moveFocus.current === "summary") summaryRef.current?.focus();
    moveFocus.current = null;
  }, [expanded]);
  const expand = () => {
    moveFocus.current = "first";
    setExpanded(true);
  };
  const collapse = () => {
    moveFocus.current = "summary";
    setExpanded(false);
    setHovered(null);
  };

  return (
    <section ref={root} aria-labelledby="funnel-title" className="mt-28 flex flex-col gap-7">
      <div className="flex max-w-[720px] flex-col gap-3.5">
        <span className="font-mono text-xs uppercase tracking-[0.1em] text-primary">
          OWASP/NodeGoat · full run, four of five flagged paths fired
        </span>
        <h2
          id="funnel-title"
          className="font-heading text-[clamp(2rem,4vw,2.75rem)] leading-none font-black tracking-[-0.035em]"
        >
          {/* non-breaking spaces keep each count with its word: never "1 / exploited" */}
          13{"\u00a0"}paths scored. 4{"\u00a0"}fired. 4{"\u00a0"}exploited.{" "}
          <span className="text-fixed">1{"\u00a0"}fixed.</span>
        </h2>
        <p className="max-w-[62ch] text-sm leading-relaxed text-muted-foreground">
          Four of the five paths triage marked exploitable were fired in the sandbox and returned proof — the two
          documented NodeGoat benchmark flaws plus two more exploits; the top one was patched and the same attack
          re-fired.
        </p>
      </div>

      {/* items-start: the list rows and the curve starts share the same 36px pitch, so row i lines
          up with curve i only if both columns begin at the top of the card */}
      <div className="flex flex-wrap items-start gap-6 bg-card p-5 shadow-card sm:p-7">
        <ol
          aria-label="Scored paths"
          className="relative m-0 w-full max-w-[420px] min-w-0 flex-[1_1_400px] list-none p-0 sm:[height:var(--rows-h)]"
          style={
            {
              "--rows-h": `${HEIGHT}px`,
              "--band-top": `${(SHOWN + REST.length / 2) * ROW}px`,
            } as React.CSSProperties
          }
        >
          {PATHS.slice(0, SHOWN).map((p, i) => {
            const { d, d2 } = timing(i);
            const proven = i === 0;
            return (
              <li
                key={`${p.route}-${p.via}`}
                className={cn(
                  "flex items-center justify-between gap-3 font-mono text-xs",
                  proven ? "pv-in" : "pv-row",
                  proven || strong(p.score) ? "text-foreground" : "text-muted-foreground",
                )}
                style={{ height: ROW, ...vars(d, d2) }}
                // hovering any row lights up its strand; only the six weak rows are clickable
                onMouseEnter={() => setHovered(i)}
                onMouseLeave={() => setHovered(null)}
              >
                {/* the route may shrink, but "via <sink>" never truncates: it is what tells
                    the two /allocations rows apart ($where is a benchmark flaw, find is a bonus) */}
                <span
                  className={cn("flex min-w-0 flex-1 items-baseline gap-1", proven && "pv-heal font-bold text-fixed")}
                  style={proven ? vars(d, d2) : undefined}
                >
                  <span className="min-w-0 truncate">{p.route}</span>
                  <span className={cn("shrink-0", proven ? "font-normal opacity-70" : "text-muted-foreground")}>
                    via {p.via}
                  </span>
                </span>
                <span className="flex shrink-0 items-baseline gap-2">
                  {/* the top paths say how far each one got; the top one's story is in the card below.
                      the proven row gets a tag too (in green), so counting tags still gives 4 exploited */}
                  {p.outcome && (
                    <span
                      title={
                        p.outcome === "not-proven"
                          ? "Triage scored this 9/10. The model did not return a usable attack, so the sandbox did not run it."
                          : undefined
                      }
                      className={cn(
                        "font-sans text-[10px] font-semibold uppercase tracking-[0.08em]",
                        proven || p.outcome === "fixed"
                          ? "text-fixed"
                          : p.outcome === "exploited"
                            ? "text-exploit"
                            : "text-muted-foreground",
                      )}
                    >
                      {proven ? "exploited · fixed" : p.outcome === "exploited" ? "exploited" : "not proven"}
                    </span>
                  )}
                  <span className={cn("tabular-nums", proven && "pv-heal font-bold text-fixed")} style={proven ? vars(d, d2) : undefined}>
                    {p.score}/10
                  </span>
                </span>
              </li>
            );
          })}
          {expanded ? (
            REST.map((p, k) => {
              const i = SHOWN + k;
              return (
                <li key={`${p.route}-${p.via}`} style={{ height: ROW }}>
                  <button
                    ref={k === 0 ? firstWeakRef : undefined}
                    type="button"
                    onClick={collapse}
                    onMouseEnter={() => setHovered(i)}
                    onMouseLeave={() => setHovered(null)}
                    onFocus={() => setHovered(i)}
                    onBlur={() => setHovered(null)}
                    aria-label={`${p.route} via ${p.via}, ${p.score}/10. Hide the weak leads`}
                    className={cn(
                      "flex h-full w-full cursor-pointer items-center justify-between gap-3 text-left font-mono text-xs transition-colors",
                      "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50",
                      "motion-safe:animate-in motion-safe:fade-in-0 motion-safe:slide-in-from-top-1",
                      hovered === i ? "text-foreground" : "text-muted-foreground",
                    )}
                    style={{ animationDelay: `${k * 40}ms`, animationFillMode: "both" }}
                  >
                    <span className="truncate">
                      {p.route} <span className={hovered === i ? "text-foreground/70" : "opacity-70"}>via {p.via}</span>
                    </span>
                    <span className="tabular-nums">{p.score}/10</span>
                  </button>
                </li>
              );
            })
          ) : (
            /* Sits in the middle of the faint-curve band instead of leaving the space under the
               rows empty. Below sm the curves are hidden, so it falls back into the normal flow. */
            <li
              className="pv-row text-xs text-muted-foreground sm:absolute sm:inset-x-0 sm:-translate-y-1/2 sm:[top:var(--band-top)]"
              style={{ height: ROW, ...vars(0.4, 2.2) }}
            >
              <button
                ref={summaryRef}
                type="button"
                onClick={expand}
                aria-expanded={false}
                className="group flex h-full w-full cursor-pointer items-center gap-2 transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
              >
                <span aria-hidden className="h-px flex-1 bg-border transition-colors group-hover:bg-foreground/30" />
                <span className="shrink-0">
                  + {REST.length} weak leads, scored {REST_RANGE}
                </span>
                <span aria-hidden className="h-px flex-1 bg-border transition-colors group-hover:bg-foreground/30" />
              </button>
            </li>
          )}
        </ol>

        {/* the strands are elastic: hover leans them, press and drag pulls one, let go and they wobble home */}
        <svg
          ref={svg}
          aria-hidden
          viewBox={`0 0 ${W} ${HEIGHT}`}
          preserveAspectRatio="none"
          className="hidden min-w-[220px] flex-[1_1_320px] cursor-grab touch-pan-y select-none sm:block"
          style={{ height: HEIGHT }}
        >
          {PATHS.map((p, i) => {
            const { d, d2 } = timing(i);
            const proven = i === 0;
            return (
              <path
                key={i}
                ref={(el) => {
                  paths.current[i] = el;
                }}
                className={proven ? "pv-proven" : "pv-path"}
                pathLength={100}
                d={strandPath(STRANDS[i].y, MID, W)}
                fill="none"
                stroke={proven ? "var(--yes)" : "var(--foreground)"}
                strokeWidth={proven ? 3 : hovered === i ? 2 : 1.25}
                strokeDasharray={100}
                vectorEffect="non-scaling-stroke"
                style={{
                  ...vars(0.2 + d, d2),
                  // a hovered weak lead goes dark with its row; open weak leads read a little stronger
                  opacity: proven ? 1 : hovered === i ? 0.95 : strong(p.score) ? 0.6 : expanded && i >= SHOWN ? 0.3 : 0.15,
                }}
              />
            );
          })}
        </svg>

        <div className="flex w-full max-w-[320px] flex-[1_1_260px] flex-col gap-3.5 self-center bg-background p-5 shadow-popover">
          <div className="flex flex-col gap-1">
            <span className="font-mono text-sm font-bold">{top.route}</span>
            <span className="text-[13px] text-muted-foreground">Server-side code injection (eval) · {top.score}/10</span>
          </div>
          <Stage at={2.9} label="Exploited" tone="text-exploit" detail="HTTP 200 · pp1337 in the response" />
          <Stage at={3.6} label="Patched" tone="text-muted-foreground" detail="eval → parseInt" />
          <Stage at={4.3} label="Re-attacked" tone="text-fixed" detail="Same request · pp1337 gone" />
        </div>
      </div>

      {/* "not proven" is about the attempt, not the score: say what the score is and why the 9/10 stayed unproven */}
      <p className="m-0 max-w-[90ch] text-xs leading-relaxed text-muted-foreground">
        Score is triage&apos;s risk estimate from one model call per path, not a proof. Not proven means the sandbox
        produced no proof. On POST /login the model did not return a usable attack, so the sandbox never fired it.
      </p>
    </section>
  );
}

function Stage({ at, label, tone, detail }: { at: number; label: string; tone: string; detail: string }) {
  return (
    <div className="pv-in flex flex-col gap-0.5 border-t border-border pt-3" style={vars(at)}>
      <span className={cn("text-[11px] font-semibold uppercase tracking-[0.1em]", tone)}>{label}</span>
      <span className="font-mono text-xs">{detail}</span>
    </div>
  );
}
