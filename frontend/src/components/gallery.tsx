"use client";

import { useEffect, useState } from "react";
import { listRuns, type RunSummary } from "@/lib/api";
import { shortSource } from "@/lib/format";
import { Badge } from "@/components/ui/badge";
import { StackIcon, stackIconLabel } from "@/components/stack-badge";
import { cn } from "@/lib/utils";

function outcome(r: RunSummary): { text: string; variant: "yes" | "no" | "secondary" } {
  if (r.proven && r.fixed) return { text: "Proven and fixed", variant: "yes" };
  if (r.proven) return { text: r.proof === "judged" ? "Proven (judged)" : "Proven", variant: "no" };
  if (r.mode === "reason") return { text: `${r.leads} found, not yet proven`, variant: "secondary" };
  if (r.error) return { text: "Stopped early", variant: "secondary" };
  return { text: "Nothing proven", variant: "secondary" };
}

/** Saved runs from the laptop, with full sandbox proof, so the public page still shows the whole story. */
export function Gallery({ onOpen }: { onOpen: (runId: string) => void }) {
  const [runs, setRuns] = useState<RunSummary[] | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    listRuns()
      .then((r) => {
        setRuns(r.filter((x) => x.replayable));
        setFailed(false);
      })
      .catch(() => setFailed(true));
  }, []);

  if (failed || !runs) return null;
  const featured = runs.filter((r) => r.featured);
  const local = runs.filter((r) => !r.featured);
  return (
    <>
      <RunList
        id="saved"
        title="Saved runs"
        note="Full runs in the Docker sandbox. Open one to replay every step."
        runs={featured}
        onOpen={onOpen}
      />
      <RunList id="gallery-local" title="Your earlier runs" runs={local} onOpen={onOpen} small />
    </>
  );
}

function RunList({
  id,
  title,
  note,
  runs,
  onOpen,
  small = false,
}: {
  id: string;
  title: string;
  note?: string;
  runs: RunSummary[];
  onOpen: (runId: string) => void;
  small?: boolean;
}) {
  if (runs.length === 0) return null;
  return (
    <section id={id} aria-labelledby={`${id}-title`} className={cn("flex flex-col gap-5", small ? "mt-14" : "mt-24")}>
      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2">
        <h2
          id={`${id}-title`}
          className={cn(
            "font-heading tracking-[-0.03em]",
            small ? "text-2xl font-bold" : "text-4xl font-black",
          )}
        >
          {title}
          <span className="ml-3 font-mono text-sm font-normal tracking-normal text-muted-foreground">{runs.length}</span>
        </h2>
        {note && <p className="max-w-[60ch] text-sm text-muted-foreground">{note}</p>}
      </div>
      <ul className="list-none bg-card p-0 shadow-card">
        {runs.map((r) => {
          const o = outcome(r);
          return (
            <li key={r.run_id} className="border-t border-border first:border-t-0">
              <button
                type="button"
                onClick={() => onOpen(r.run_id)}
                className="grid w-full gap-x-6 gap-y-1.5 px-6 py-5 text-left transition-colors hover:bg-muted focus-visible:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring sm:grid-cols-[minmax(0,1.2fr)_minmax(0,1.6fr)_auto_20px] sm:items-center"
              >
                <span className="flex min-w-0 items-center gap-2.5">
                  {r.stack?.apps.slice(0, 3).map((a) => (
                    <span
                      key={`${a.path}:${a.framework}`}
                      role="img"
                      aria-label={stackIconLabel(a)}
                      title={stackIconLabel(a)}
                      className="inline-flex shrink-0 text-muted-foreground"
                    >
                      <StackIcon app={a} size={18} />
                    </span>
                  ))}
                  <span className="truncate font-mono text-sm">{shortSource(r.source)}</span>
                </span>
                <span className="min-w-0 text-[15px]">
                  <span className="block truncate">
                    {r.proven ? `${r.proven.tags?.title ?? r.proven.vuln_type} on ${r.proven.route}` : r.summary ?? `${r.findings} path${r.findings === 1 ? "" : "s"} scored`}
                  </span>
                  {r.benchmark && <span className="block truncate text-sm text-muted-foreground">{r.benchmark.split(";")[0]}</span>}
                </span>
                <Badge variant={o.variant}>{o.text}</Badge>
                <span aria-hidden className="hidden text-muted-foreground sm:block">→</span>
              </button>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
