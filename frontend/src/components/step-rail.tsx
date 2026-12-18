import { HugeiconsIcon } from "@hugeicons/react";
import { Cancel01Icon, Loading03Icon, MinusSignIcon, Tick02Icon } from "@hugeicons/core-free-icons";
import type { StepName } from "@/lib/api";
import { STEP_LABEL } from "@/lib/format";
import { STEPS, type StepState } from "@/lib/useRun";
import { cn } from "@/lib/utils";

const STATUS_WORD: Record<StepState["status"], string> = {
  pending: "pending",
  start: "running",
  done: "done",
  skipped: "skipped",
  error: "failed",
};

/** One short phrase for a skipped step; the full reason is in the summary, once. */
function shortSkipNote(note: string): string {
  if (/not supported yet/.test(note)) return "Not supported yet";
  if (/no candidate path/.test(note)) return "Nothing to prove";
  if (/sandbox build failed/.test(note)) return "Sandbox build failed";
  if (/Python findings|no sandbox in this mode/.test(note)) return "No sandbox here";
  if (/nothing was proven/.test(note)) return "Nothing was proven";
  if (/not requested/.test(note)) return "Not requested";
  return note.split("\n")[0].slice(0, 90);
}

/** The seven steps are a real sequence, so they are numbered 01–07. */
export function StepRail({ steps }: { steps: Record<StepName, StepState> }) {
  const shown = new Set<string>();  // the same skip reason is not repeated down the rail
  return (
    <ol className="grid grid-cols-2 gap-x-6 gap-y-4 sm:grid-cols-4 lg:grid-cols-7 lg:gap-x-3" aria-label="Run progress">
      {STEPS.map((name, i) => {
        const s = steps[name];
        const running = s.status === "start";
        return (
          <li key={name} className="min-w-0" aria-current={running ? "step" : undefined} aria-label={`${STEP_LABEL[name]}: ${STATUS_WORD[s.status]}`}>
            <div
              className={cn(
                "relative mb-2 h-0.5 overflow-hidden bg-border",
                running && "bg-foreground/15",
                s.status === "done" && "bg-foreground",
                s.status === "error" && "bg-exploit",
              )}
            >
              {running && (
                <span aria-hidden className="absolute inset-y-0 left-0 w-1/3 bg-foreground motion-safe:animate-[step-sweep_1.4s_ease-in-out_infinite]" />
              )}
            </div>
            <div className="flex items-baseline gap-2 text-[12px] leading-snug">
              <span className="shrink-0 font-mono text-[11px] tabular-nums text-muted-foreground">
                {String(i + 1).padStart(2, "0")}
              </span>
              <span className={cn("min-w-0", s.status === "pending" || s.status === "skipped" ? "text-muted-foreground" : "")}>
                {STEP_LABEL[name]}
              </span>
              {s.status === "done" && <HugeiconsIcon icon={Tick02Icon} size={13} className="ml-auto shrink-0 self-center text-foreground" aria-hidden />}
              {s.status === "skipped" && <HugeiconsIcon icon={MinusSignIcon} size={13} className="ml-auto shrink-0 self-center text-muted-foreground" aria-hidden />}
              {s.status === "error" && <HugeiconsIcon icon={Cancel01Icon} size={13} className="ml-auto shrink-0 self-center text-exploit" aria-hidden />}
              {running && <HugeiconsIcon icon={Loading03Icon} size={13} className="ml-auto shrink-0 self-center motion-safe:animate-spin" aria-hidden />}
            </div>
            {s.status === "skipped" && s.note && (() => {
              const key = s.note;
              if (shown.has(key)) return null;
              shown.add(key);
              return <p className="mt-1 text-[11px] text-muted-foreground">Skipped: {shortSkipNote(s.note)}</p>;
            })()}
            {s.status === "error" && s.note && <p className="mt-1 text-[11px] text-exploit">{s.note}</p>}
          </li>
        );
      })}
    </ol>
  );
}
