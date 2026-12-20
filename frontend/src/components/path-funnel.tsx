"use client";

import { usePlayOnView } from "@/components/motion/use-play-on-view";
import { cn } from "@/lib/utils";

/** The 13 scored paths from a real full run on OWASP/NodeGoat, strongest first. */
const PATHS: { route: string; via: string; score: number }[] = [
  { route: "POST /contributions", via: "eval", score: 10 },
  { route: "GET /allocations/:userId", via: "$where", score: 9 },
  { route: "GET /allocations/:userId", via: "find", score: 9 },
  { route: "POST /login", via: "findOne", score: 8 },
  { route: "POST /signup", via: "findOne", score: 7 },
  { route: "POST /contributions", via: "update", score: 2 },
  { route: "POST /signup", via: "insert", score: 1 },
  { route: "POST /profile", via: "update", score: 1 },
  { route: "POST /contributions", via: "getUserById", score: 1 },
  { route: "POST /benefits", via: "update", score: 1 },
  { route: "GET /allocations/:userId", via: "getUserById", score: 1 },
  { route: "POST /memos", via: "insert", score: 1 },
  { route: "POST /benefits", via: "find", score: 0 },
];

const ROW = 30; // px per row; the curves start at each row's centre
const HEIGHT = PATHS.length * ROW;
const MID = HEIGHT / 2;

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

  return (
    <section ref={root} aria-labelledby="funnel-title" className="mt-28 flex flex-col gap-7">
      <div className="flex max-w-[720px] flex-col gap-3.5">
        <span className="font-mono text-xs uppercase tracking-[0.1em] text-primary">Sample run · OWASP/NodeGoat</span>
        <h2
          id="funnel-title"
          className="font-heading text-[clamp(2rem,4vw,2.75rem)] leading-none font-black tracking-[-0.035em]"
        >
          {/* non-breaking spaces keep each count with its word: never "1 / exploited" */}
          13{"\u00a0"}paths scored. 1{"\u00a0"}exploited. <span className="text-fixed">1{"\u00a0"}fixed.</span>
        </h2>
        <p className="text-base leading-[1.55] text-muted-foreground">
          Every route where user input reaches a risky call gets a score. The strongest leads are attacked in a sandbox,
          and only what is exploited becomes a finding. The rest stay leads.
        </p>
      </div>

      <div className="flex flex-wrap items-center gap-6 bg-card p-5 shadow-card sm:p-7">
        <ol aria-label="Scored paths" className="m-0 w-full max-w-[360px] min-w-0 flex-[1_1_300px] list-none p-0">
          {PATHS.map((p, i) => {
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
              >
                <span className={cn("truncate", proven && "pv-heal font-bold text-fixed")} style={proven ? vars(d, d2) : undefined}>
                  {p.route}{" "}
                  <span className={proven ? "font-normal opacity-70" : "text-muted-foreground"}>via {p.via}</span>
                </span>
                <span className={cn("tabular-nums", proven && "pv-heal font-bold text-fixed")} style={proven ? vars(d, d2) : undefined}>
                  {p.score}/10
                  {proven && <span className="sr-only">, exploited and fixed</span>}
                </span>
              </li>
            );
          })}
        </ol>

        <svg
          aria-hidden
          viewBox={`0 0 400 ${HEIGHT}`}
          preserveAspectRatio="none"
          className="hidden min-w-[160px] flex-[1_1_200px] sm:block"
          style={{ height: HEIGHT }}
        >
          {PATHS.map((p, i) => {
            const { d, d2 } = timing(i);
            const y = i * ROW + ROW / 2;
            const proven = i === 0;
            return (
              <path
                key={i}
                className={proven ? "pv-proven" : "pv-path"}
                pathLength={100}
                d={`M0 ${y} C 160 ${y}, 240 ${MID}, 400 ${MID}`}
                fill="none"
                stroke={proven ? "var(--yes)" : "var(--foreground)"}
                strokeWidth={proven ? 2.5 : 1}
                strokeDasharray={100}
                vectorEffect="non-scaling-stroke"
                style={{ ...vars(0.2 + d, d2), opacity: proven ? 1 : strong(p.score) ? 0.6 : 0.15 }}
              />
            );
          })}
        </svg>

        <div className="flex w-full max-w-[320px] flex-[1_1_260px] flex-col gap-3.5 bg-background p-5 shadow-popover">
          <div className="flex flex-col gap-1">
            <span className="font-mono text-sm font-bold">{top.route}</span>
            <span className="text-[13px] text-muted-foreground">Server-side code injection (eval) · {top.score}/10</span>
          </div>
          <Stage at={2.9} label="Exploited" tone="text-exploit" detail="HTTP 200 · pp1337 in the response" />
          <Stage at={3.6} label="Patched" tone="text-muted-foreground" detail="eval → parseInt" />
          <Stage at={4.3} label="Re-attacked" tone="text-fixed" detail="Same request · pp1337 gone" />
        </div>
      </div>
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
