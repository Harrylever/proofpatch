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

/** The seven steps are a real sequence, so they are numbered 01–07. */
export function StepRail({ steps }: { steps: Record<StepName, StepState> }) {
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
              <span className={cn(s.status === "pending" && "text-muted-foreground")}>{STEP_LABEL[name]}</span>
            </div>
            {s.status === "skipped" && s.note && <p className="mt-1 text-[11px] text-muted-foreground">Skipped: {s.note}</p>}
            {s.status === "error" && s.note && <p className="mt-1 text-[11px] text-exploit">{s.note}</p>}
          </li>
        );
      })}
    </ol>
  );
}
