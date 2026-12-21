import type { StepName } from "@/lib/api";
import { STEP_LABEL } from "@/lib/format";
import { STEPS, type StepState } from "@/lib/useRun";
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

/** The seven steps are a real sequence, so they are numbered 01–07. */
export function StepRail({ steps }: { steps: Record<StepName, StepState> }) {
  const shown = new Set<string>();  // the same skip reason is not repeated down the rail
  return (
    <ol className="grid list-none grid-cols-2 gap-x-1.5 gap-y-5 p-0 sm:grid-cols-4 lg:grid-cols-7" aria-label="Run progress">
      {STEPS.map((name, i) => {
        const s = steps[name];
        const running = s.status === "start";
        const done = s.status === "done";
        return (
          <li
            key={name}
            className="flex min-w-0 flex-col gap-2.5 pr-2"
            aria-current={running ? "step" : undefined}
            aria-label={`${STEP_LABEL[name]}: ${STATUS_WORD[s.status]}`}
          >
            <div
              className={cn(
                "relative h-1 overflow-hidden bg-muted",
                running && "bg-primary/15",
                done && "bg-foreground",
                s.status === "error" && "bg-exploit",
              )}
            >
              {running && (
                <span aria-hidden className="absolute inset-y-0 left-0 w-2/5 bg-primary motion-safe:animate-[step-sweep_1.8s_linear_infinite]" />
              )}
            </div>
            <span className="font-mono text-[11px] text-muted-foreground">
              {String(i + 1).padStart(2, "0")} · {STATUS_WORD[s.status]}
            </span>
            <span
              className={cn(
                "text-sm leading-snug",
                running ? "font-semibold" : "font-normal",
                done || running ? "text-foreground" : "text-muted-foreground",
              )}
            >
              {STEP_LABEL[name]}
            </span>
            {s.status === "skipped" && s.note && (() => {
              const key = s.note;
              if (shown.has(key)) return null;
              shown.add(key);
              return <p className="text-[11px] text-muted-foreground">Skipped: {shortSkipNote(s.note)}</p>;
            })()}
            {s.status === "error" && s.note && <p className="text-[11px] text-exploit">{s.note}</p>}
          </li>
        );
      })}
    </ol>
  );
}
