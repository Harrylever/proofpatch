import { HugeiconsIcon } from "@hugeicons/react";
import { Alert02Icon, CheckmarkCircle02Icon, MinusSignCircleIcon } from "@hugeicons/core-free-icons";
import type { StepName } from "@/lib/api";
import { STEP_LABEL } from "@/lib/format";
import { STEPS, type StepState } from "@/lib/useRun";
import { cn } from "@/lib/utils";

/** The seven steps are a real sequence, so they are numbered. */
export function StepRail({ steps }: { steps: Record<StepName, StepState> }) {
  return (
    <ol className="grid grid-cols-2 gap-x-6 gap-y-3 sm:grid-cols-4 lg:grid-cols-7 lg:gap-x-3" aria-label="Run progress">
      {STEPS.map((name, i) => {
        const s = steps[name];
        const running = s.status === "start";
        return (
          <li key={name} className="min-w-0" aria-current={running ? "step" : undefined}>
            <div
              className={cn(
                "mb-2 h-1 rounded-full bg-border transition-colors",
                running && "bg-foreground/60 motion-safe:animate-pulse",
                s.status === "done" && "bg-foreground",
                s.status === "error" && "bg-exploit",
              )}
            />
            <div className="flex items-start gap-1.5 text-sm">
              <span className="tabular-nums text-muted-foreground">{i + 1}</span>
              <span className={cn("leading-snug", s.status === "pending" && "text-muted-foreground")}>
                {STEP_LABEL[name]}
              </span>
              {s.status === "done" && (
                <HugeiconsIcon icon={CheckmarkCircle02Icon} size={15} className="mt-0.5 shrink-0" aria-label="done" />
              )}
              {s.status === "skipped" && (
                <HugeiconsIcon icon={MinusSignCircleIcon} size={15} className="mt-0.5 shrink-0 text-muted-foreground" aria-label="skipped" />
              )}
              {s.status === "error" && (
                <HugeiconsIcon icon={Alert02Icon} size={15} className="mt-0.5 shrink-0 text-exploit" aria-label="failed" />
              )}
            </div>
            {s.status === "skipped" && s.note && <p className="mt-1 text-xs text-muted-foreground">Skipped: {s.note}</p>}
            {s.status === "error" && s.note && <p className="mt-1 text-xs text-exploit">{s.note}</p>}
          </li>
        );
      })}
    </ol>
  );
}
