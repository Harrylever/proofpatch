"use client";

import { useEffect, useRef } from "react";
import { STEP_LABEL } from "@/lib/format";
import type { TrailEntry } from "@/lib/trail";
import { cn } from "@/lib/utils";

const TONE = { fail: "bg-fail", pass: "bg-pass", problem: "bg-foreground" } as const;

const clock = (s: number) => {
  const v = Math.max(0, Math.floor(s));
  return `${String(Math.floor(v / 60)).padStart(2, "0")}:${String(v % 60).padStart(2, "0")}`;
};

function Entries({ entries, startedAt }: { entries: TrailEntry[]; startedAt: number | null }) {
  return entries.map((e, i) => (
    <li key={e.id} className="relative flex gap-4 pb-5 last:pb-0 motion-safe:animate-in motion-safe:fade-in-0">
      {/* the rail runs from this entry's mark to the next one */}
      {i < entries.length - 1 && <span aria-hidden className="absolute top-3 bottom-[-6px] left-[3.5px] w-px bg-hairline" />}
      <span aria-hidden className={cn("relative mt-1.5 size-2 shrink-0", e.tone ? TONE[e.tone] : "bg-quiet")} />
      <div className="min-w-0 flex-1">
        <div className="flex items-baseline justify-between gap-4">
          <span className="text-[13px] text-quiet">{STEP_LABEL[e.step]}</span>
          {startedAt != null && <span className="shrink-0 font-mono text-[11px] text-quiet tabular-nums">{clock(e.t - startedAt)}</span>}
        </div>
        <p className={cn("m-0 mt-0.5 text-[15px] leading-snug font-medium wrap-anywhere", e.tone === "fail" && "text-fail-ink", e.tone === "pass" && "text-pass-ink")}>
          {e.route && <span className="font-mono text-[13px]">{e.route} </span>}
          {e.text}
        </p>
        {e.reason && <p className="m-0 mt-1 max-w-[68ch] text-sm leading-relaxed text-muted-foreground wrap-anywhere">{e.reason}</p>}
        {e.reason && e.model && <p className="m-0 mt-1 font-mono text-[11px] text-quiet wrap-anywhere">{e.model}</p>}
      </div>
    </li>
  ));
}

/** Everything the run did, oldest first. Open and following the newest entry while the run is
 *  going; folded away once there is a result to read instead. */
export function RunTrail({ entries, startedAt, live }: { entries: TrailEntry[]; startedAt: number | null; live: boolean }) {
  const box = useRef<HTMLDivElement>(null);
  const following = useRef(true);  // off while the reader has scrolled up to look at something

  useEffect(() => {
    const el = box.current;
    if (live && el && following.current) el.scrollTop = el.scrollHeight;
  }, [entries.length, live]);

  if (entries.length === 0) return null;
  if (!live)
    return (
      <details className="bg-card shadow-card">
        <summary className="cursor-pointer px-6 py-4 text-[15px] font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50 sm:px-7">
          What the models did and why
          <span className="ml-3 font-mono text-xs font-normal text-quiet">{entries.length} entries</span>
        </summary>
        <ol className="m-0 list-none border-t border-hairline px-6 py-6 sm:px-7">
          <Entries entries={entries} startedAt={startedAt} />
        </ol>
      </details>
    );
  return (
    <section aria-labelledby="trail-title" className="bg-card shadow-card">
      <h2 id="trail-title" className="m-0 border-b border-hairline px-6 py-4 text-[15px] font-semibold sm:px-7">
        What the models are doing and why
      </h2>
      <div
        ref={box}
        role="log"
        aria-labelledby="trail-title"
        tabIndex={0}
        onScroll={(e) => {
          const el = e.currentTarget;
          following.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
        }}
        className="max-h-[440px] overflow-y-auto px-6 py-6 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50 sm:px-7"
      >
        <ol className="m-0 list-none p-0">
          <Entries entries={entries} startedAt={startedAt} />
        </ol>
      </div>
    </section>
  );
}
