"use client";

import { useEffect, useState } from "react";
import { listRuns, type RunSummary } from "@/lib/api";
import { shortSource } from "@/lib/format";
import { cn } from "@/lib/utils";
import { SectionLabel } from "./section-label";

function outcome(r: RunSummary): { text: string; className: string } {
  if (r.proven && r.fixed) return { text: "Proven and fixed", className: "text-fixed" };
  if (r.proven) return { text: r.proof === "judged" ? "Proven (judged)" : "Proven", className: "text-exploit" };
  if (r.mode === "reason") return { text: `${r.leads} found, not yet proven`, className: "text-muted-foreground" };
  if (r.error) return { text: "Stopped early", className: "text-muted-foreground" };
  return { text: "Nothing proven", className: "text-muted-foreground" };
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
        id="gallery-demo"
        index="02"
        title="Saved runs"
        note="Full runs in the Docker sandbox, recorded on a laptop. Open one to replay every step."
        runs={featured}
        onOpen={onOpen}
      />
      <RunList id="gallery-local" title="Your earlier runs" runs={local} onOpen={onOpen} />
    </>
  );
}

function RunList({
  id,
  index,
  title,
  note,
  runs,
  onOpen,
}: {
  id: string;
  index?: string;
  title: string;
  note?: string;
  runs: RunSummary[];
  onOpen: (runId: string) => void;
}) {
  if (runs.length === 0) return null;
  return (
    <section aria-labelledby={id}>
      <SectionLabel index={index}>{title} ({runs.length})</SectionLabel>  {/* the count, not a section number */}
      <h2 id={id} className="sr-only">
        {title}
      </h2>
      {note && <p className="mt-1.5 max-w-[60ch] text-sm text-muted-foreground">{note}</p>}
      <ul className="mt-4 divide-y divide-border border-y border-border">
        {runs.map((r) => {
          const o = outcome(r);
          return (
            <li key={r.run_id}>
              <button
                type="button"
                onClick={() => onOpen(r.run_id)}
                className="grid w-full gap-x-4 gap-y-0.5 px-3 py-3.5 text-left transition-colors hover:bg-muted focus-visible:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring sm:grid-cols-[1fr_auto]"
              >
                <span className="min-w-0">
                  <span className="block truncate font-mono text-[13px]">{shortSource(r.source)}</span>
                  <span className="block truncate text-sm text-muted-foreground">
                    {r.proven ? `${r.proven.tags?.title ?? r.proven.vuln_type} on ${r.proven.route}` : r.summary ?? `${r.findings} path${r.findings === 1 ? "" : "s"} scored`}
                  </span>
                  {r.benchmark && <span className="block text-sm">{r.benchmark.split(";")[0]}</span>}
                </span>
                <span className={cn("text-sm sm:text-right", o.className)}>{o.text}</span>
              </button>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
