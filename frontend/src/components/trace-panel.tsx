"use client";

import { useEffect, useRef } from "react";
import type { ModelCall } from "@/lib/api";
import { CALL_LABEL } from "@/lib/format";
import { cn } from "@/lib/utils";

/** Fireworks Nexus Auto picks a model per call; this lists each call and the model that served it. */
export function TracePanel({ calls, live, finished = false }: { calls: ModelCall[]; live: boolean; finished?: boolean }) {
  const end = useRef<HTMLDivElement>(null);
  const list = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (live) end.current?.scrollIntoView({ block: "nearest" });
    // once the run is over, show the list from its first row instead of a half-cut row at the top
    else if (list.current) list.current.scrollTop = 0;
  }, [calls.length, live]);

  const served = calls.filter((c) => c.model);
  const byModel = new Map<string, number>();
  for (const c of served) byModel.set(c.model!, (byModel.get(c.model!) ?? 0) + 1);

  return (
    <section aria-labelledby="trace-title" className="flex max-h-[calc(100vh-6rem)] flex-col bg-card shadow-card">
      <header className="border-b border-border px-5 py-4">
        <h2 id="trace-title" className="flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.1em]">
          {live && (
            <span aria-hidden className="inline-block size-1.5 bg-route motion-safe:animate-[pulse-dot_1.2s_ease-in-out_infinite]" />
          )}
          Nexus routing
        </h2>
        <p className="mb-0 mt-2.5 text-[13px] leading-normal text-muted-foreground">
          Every model call is sent to <code className="font-mono">model=&quot;auto&quot;</code>. Each row shows the
          model Nexus picked.
        </p>
        {byModel.size > 0 && (
          <ul className="mt-3 flex list-none flex-wrap gap-2 p-0">
            {[...byModel].map(([m, n]) => (
              <li key={m} className="bg-route-soft px-2 py-1 font-mono text-[11px] break-all text-route">
                {m} <span className="text-route/70">×{n}</span>
              </li>
            ))}
          </ul>
        )}
      </header>
      <div ref={list} className="min-h-24 flex-1 overflow-y-auto" aria-live="polite">
        {calls.length === 0 ? (
          <p className="px-5 py-6 text-center text-sm text-muted-foreground">
            {finished ? "No model calls: the run stopped before ranking the risks." : "Model calls appear here as the run goes."}
          </p>
        ) : (
          <ol className="list-none p-0">
            {calls.map((c) => (
              <li
                key={c.id}
                className={cn(
                  "flex items-baseline justify-between gap-3 border-t border-border px-5 py-3 first:border-t-0 motion-safe:animate-in motion-safe:fade-in-0",
                  c.error && "bg-exploit-soft",
                )}
              >
                <div className="flex min-w-0 flex-col gap-0.5">
                  <span className="truncate text-[13px]">{CALL_LABEL[c.step] ?? c.step}</span>
                  <span className={cn("truncate font-mono text-[11px]", c.error ? "text-exploit" : "text-route")}>
                    {c.error ? `${c.error}${c.attempt === 1 ? ", retrying" : ""}` : c.model}
                    {c.finish_reason === "length" && <span className="text-muted-foreground"> (ran out of room)</span>}
                  </span>
                </div>
                <span className="shrink-0 font-mono text-xs whitespace-nowrap tabular-nums text-muted-foreground">
                  {c.latency_s !== undefined ? `${c.latency_s.toFixed(1)} s` : ""}
                </span>
              </li>
            ))}
          </ol>
        )}
        <div ref={end} />
      </div>
    </section>
  );
}
