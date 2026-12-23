"use client";

import { useEffect, useState } from "react";
import type { StepName } from "@/lib/api";
import { STEP_LABEL } from "@/lib/format";
import { STEPS, type RunState, type StepState } from "@/lib/useRun";
import { cn } from "@/lib/utils";

const STATUS_WORD: Record<StepState["status"], string> = {
  pending: "waiting",
  start: "running",
  done: "done",
  skipped: "skipped",
  error: "failed",
};

/** One short phrase for a skipped step; the full reason is in the summary, once. */
export function shortSkipNote(note: string): string {
  if (/not supported yet/.test(note)) return "Not supported yet";
  if (/no candidate path/.test(note)) return "Nothing to prove";
  if (/sandbox build failed/.test(note)) return "Sandbox build failed";
  if (/Server Actions have no URL/.test(note)) return "Server Actions: no URL";
  if (/stay "found, not yet proven"|no sandbox in this mode/.test(note)) return "No sandbox here";
  if (/nothing was proven/.test(note)) return "Nothing was proven";
  if (/not requested/.test(note)) return "Not requested";
  return note.split("\n")[0].slice(0, 90);
}

/** What the worker is doing now, read from its latest events, and the step it belongs to. */
export function activity(run: RunState): { step: StepName; text: string } {
  const { steps, attempts } = run;
  const on = (s: StepName) => steps[s].status === "start";
  const last = attempts.at(-1);
  if (on("report")) return { step: "report", text: "Writing the report" };
  if (on("patch")) {
    const written = (last?.stage === "patch" || last?.stage === "chain_patch") && !("problem" in last && last.problem);
    return {
      step: "patch",
      text: written ? "Rebuilding with the patch and firing the same attack again" : "Writing a patch",
    };
  }
  if (on("exploit") && run.mode === "reason") return { step: "exploit", text: "Writing a proposed exploit. It will not be run" };
  if (on("verify")) {
    const planned = (last?.stage === "exploit" || last?.stage === "chain") && !!last.plan && !("problem" in last && last.problem);
    return planned
      ? { step: "verify", text: "Firing the exploit in the sandbox" }
      : { step: "exploit", text: attempts.length ? "Writing the next exploit" : "Writing an exploit" };
  }
  // the worker opens the exploit step first, then brings the sandbox up before any model call
  if (on("exploit")) return { step: "exploit", text: "Building the app in a sandbox. This can take a few minutes" };
  if (on("triage")) {
    const n = run.findings.length;
    return { step: "triage", text: n ? `Ranking the risky paths, ${n} of ${run.toScore} scored` : "Ranking the risky paths" };
  }
  if (on("map")) return { step: "map", text: "Mapping routes to risky calls and checking dependencies" };
  if (on("ingest")) return { step: "ingest", text: "Getting the code" };
  // between two steps: name the one that comes next
  return { step: STEPS.find((s) => steps[s].status === "pending") ?? "report", text: "Starting the next step" };
}

function Elapsed({ since, atLeast }: { since: number; atLeast: number }) {
  const [now, setNow] = useState(() => Date.now() / 1000);
  const [base, setBase] = useState({ atLeast, shown: atLeast, at: now });
  const counted = base.shown + (now - base.at);
  // a newer event moves the count forward if it is ahead, and never back
  if (atLeast !== base.atLeast) setBase({ atLeast, shown: Math.max(counted, atLeast), at: now });
  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => window.clearInterval(id);
  }, []);
  // `since` is the worker's clock. If this one is behind it, count on from what the events prove
  const s = Math.floor(Math.max(now - since, counted));
  return (
    <span className="font-mono text-xs text-lab-quiet tabular-nums">
      {String(Math.floor(s / 60)).padStart(2, "0")}:{String(s % 60).padStart(2, "0")} elapsed
    </span>
  );
}

/** The panel a run shows while it is going; the replay scrubber takes its place when it ends. */
export function RunProgress({ run, stalled }: { run: RunState; stalled: boolean }) {
  const now = activity(run);
  const shown = new Set<string>();  // the same skip reason is not repeated down the rail
  const t0 = run.startedAt;
  const latest = Math.max(0, ...Object.values(run.stepTimes).map((x) => Math.max(x.start ?? 0, x.done ?? 0)));
  return (
    <section aria-label="Run progress" className="bg-lab px-6 py-6 text-[#fbfaf9] sm:px-7">
      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2">
        <p className="m-0 text-lg leading-snug font-medium" aria-live="polite">
          {stalled ? "No updates from the worker. The run may have been interrupted" : now.text}
          {!stalled && <span aria-hidden>…</span>}
        </p>
        {t0 != null && !stalled && <Elapsed since={t0} atLeast={latest - t0} />}
      </div>
      <p className="mt-1.5 mb-0 text-sm text-lab-quiet">
        {stalled
          ? "Still trying to reconnect. If nothing changes, start a new run."
          : `Step ${STEPS.indexOf(now.step) + 1} of ${STEPS.length}`}
      </p>

      <ol className="mt-6 grid list-none grid-cols-2 gap-x-1.5 gap-y-5 p-0 sm:grid-cols-4 lg:grid-cols-7">
        {STEPS.map((name, i) => {
          const s = run.steps[name];
          const current = !stalled && name === now.step;
          // the worker keeps the exploit step open while it fires: written, so shown as done until a retry
          const done = s.status === "done" || (!stalled && s.status === "start" && i < STEPS.indexOf(now.step));
          const word = current ? "running" : done ? "done" : s.status === "start" ? (stalled ? "interrupted" : "waiting") : STATUS_WORD[s.status];
          return (
            <li key={name} className="flex min-w-0 flex-col gap-2 pr-2 text-[13px] leading-snug" aria-current={current ? "step" : undefined}>
              <div
                className={cn(
                  "relative h-1 overflow-hidden bg-white/12",
                  done && "bg-[#fbfaf9]",
                  current && "bg-signal-dark/30",
                  s.status === "error" && "bg-fail",
                )}
              >
                {current && (
                  <span aria-hidden className="absolute inset-y-0 left-0 w-2/5 bg-signal-dark motion-safe:animate-[step-sweep_1.8s_linear_infinite]" />
                )}
              </div>
              <span className={cn("text-lab-quiet", done && "text-[#fbfaf9]", current && "font-semibold text-[#fbfaf9]")}>
                {STEP_LABEL[name]}
              </span>
              <span className={cn("font-mono text-[11px] text-lab-quiet", current && "text-signal-dark", s.status === "error" && "text-fail")}>
                {word}
              </span>
              {(s.status === "skipped" || s.status === "error") && s.note && (() => {
                const key = s.note;
                if (shown.has(key)) return null;
                shown.add(key);
                return <span className="text-[11px] text-lab-quiet">{shortSkipNote(key)}</span>;
              })()}
            </li>
          );
        })}
      </ol>
    </section>
  );
}
