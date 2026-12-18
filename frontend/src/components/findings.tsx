"use client";

import { useId, useState } from "react";
import { HugeiconsIcon } from "@hugeicons/react";
import { ArrowDown01Icon } from "@hugeicons/core-free-icons";
import type { FindingCard } from "@/lib/api";
import { cn } from "@/lib/utils";
import { SectionLabel } from "./section-label";
import { TagLinks } from "./tag-links";

function status(f: FindingCard, provenId: string | null, mode: string | null) {
  if (f.id === provenId) return { text: "Proven", className: "text-exploit font-medium" };
  if (!f.parsed) return { text: "Not scored", className: "text-muted-foreground" };
  if (f.exploitable) return { text: mode === "reason" ? "Found, not yet proven" : "Found, not proven", className: "" };
  return { text: "Unlikely", className: "text-muted-foreground" };
}

/** Every path triage scored, most likely first. Only the proven one is a fact; the rest are leads. */
export function Findings({
  findings,
  provenId,
  mode,
}: {
  findings: FindingCard[];
  provenId: string | null;
  mode: string | null;
}) {
  const [open, setOpen] = useState(true);
  const listId = useId();
  if (findings.length === 0) return null;
  const count = `${findings.length} ${findings.length === 1 ? "path" : "paths"}`;
  return (
    <section aria-labelledby="findings-title">
      <SectionLabel>Findings</SectionLabel>
      <h2 id="findings-title" className="mt-2 font-heading text-xl font-semibold tracking-[-0.03em]">
        <button
          type="button"
          aria-expanded={open}
          aria-controls={listId}
          onClick={() => setOpen((o) => !o)}
          className="group/toggle flex w-full items-center justify-between gap-3 rounded-[2px] text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
        >
          <span>What the scan found</span>
          <span className="flex shrink-0 items-center gap-2 font-sans text-sm font-normal tracking-normal text-muted-foreground group-hover/toggle:text-foreground">
            <span className="font-mono text-[12px] tabular-nums">{count}</span>
            <HugeiconsIcon
              icon={ArrowDown01Icon}
              size={18}
              aria-hidden
              className={cn("transition-transform duration-200 motion-reduce:transition-none", !open && "-rotate-90")}
            />
          </span>
        </button>
      </h2>
      <p className="mt-1 text-sm text-muted-foreground">
        Paths from user input to a risky call, scored by Nexus. Only a proven one is a confirmed flaw.
      </p>
      <div
        id={listId}
        inert={!open}
        className={cn(
          "grid transition-[grid-template-rows,opacity] duration-300 ease-out motion-reduce:transition-none",
          open ? "grid-rows-[1fr] opacity-100" : "grid-rows-[0fr] opacity-0",
        )}
      >
      <div className="min-h-0 overflow-hidden">
      <ul className="mt-4 divide-y divide-border border-y border-border">
        {findings.map((f) => {
          const st = status(f, provenId, mode);
          const proven = f.id === provenId;
          return (
            <li
              key={f.id}
              className={cn(
                "grid gap-x-4 gap-y-1.5 px-1 py-3.5 sm:grid-cols-[1fr_auto]",
                proven && "border-l-2 border-exploit bg-exploit-soft/60 pl-3",
              )}
            >
              <div className="min-w-0">
                <p className="flex flex-wrap items-baseline gap-x-2">
                  <code className="font-mono text-[13px] font-medium">{f.route}</code>
                  <span className="text-sm text-muted-foreground">{f.label ?? f.tags?.title ?? f.vuln_type}</span>
                  {f.app && (
                    <span className="rounded-[2px] border border-border px-1.5 font-mono text-[11px] text-muted-foreground">
                      {f.app}
                    </span>
                  )}
                </p>
                <p className="mt-0.5 truncate text-xs text-muted-foreground">
                  <code className="font-mono">{f.where}</code> via {f.call}
                  {f.via && <>, through {f.via}</>}
                </p>
                {f.reason && <p className="mt-1 text-sm">{f.reason}</p>}
                {(f.guards?.length || f.unresolved?.length) ? (
                  <p className="mt-1 text-xs text-muted-foreground">
                    {f.guards?.length ? (
                      <>
                        Recorded guards/decorators: <code className="font-mono">{f.guards.join(", ")}</code> (access
                        control not evaluated).{" "}
                      </>
                    ) : null}
                    {f.unresolved?.length ? (
                      <>The code that decides this was not available to the scan (<code className="font-mono">{f.unresolved[0]}</code>{f.unresolved.length > 1 ? ` and ${f.unresolved.length - 1} more` : ""}), so the score is capped.</>
                    ) : null}
                  </p>
                ) : null}
              </div>
              <div className="flex flex-row items-center gap-3 sm:flex-col sm:items-end sm:gap-1.5">
                <span className={cn("text-sm", st.className)}>{st.text}</span>
                {f.parsed && (
                  <span className="flex items-center gap-1.5 text-xs tabular-nums text-muted-foreground" aria-label={`risk score ${f.score} of 10`}>
                    <span className="flex gap-px" aria-hidden>
                      {Array.from({ length: 10 }, (_, i) => (
                        <span key={i} className={cn("h-2 w-1 rounded-none", i < f.score ? "bg-foreground/80" : "bg-border")} />
                      ))}
                    </span>
                    {f.score}/10
                  </span>
                )}
                {f.tags && <TagLinks tags={f.tags} />}
              </div>
            </li>
          );
        })}
      </ul>
      </div>
      </div>
    </section>
  );
}
