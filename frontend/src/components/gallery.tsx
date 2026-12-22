"use client";

import { useEffect, useState } from "react";
import { listRuns, type RunSummary } from "@/lib/api";
import { shortSource } from "@/lib/format";
import { Badge } from "@/components/ui/badge";
import { StackIcon, stackIconLabel } from "@/components/stack-badge";
import { cn } from "@/lib/utils";

function outcome(r: RunSummary): { text: string; variant: "yes" | "no" | "secondary" } {
  if (r.chain?.proven) return { text: r.chain.fixed ? "Chain proven and fixed" : "Chain proven", variant: r.chain.fixed ? "yes" : "no" };
  if (r.proven && r.fixed) return { text: "Proven and fixed", variant: "yes" };
  if (r.proven) return { text: r.proof === "judged" ? "Proven (judged)" : "Proven", variant: "no" };
  if (r.mode === "reason") return { text: `${r.leads} found, not yet proven`, variant: "secondary" };
  if (r.error) return { text: "Stopped early", variant: "secondary" };
  return { text: "Nothing proven", variant: "secondary" };
}

/** A readable name: "Express demo" for the repo's own targets, otherwise owner/repo without the path. */
function runName(r: RunSummary): string {
  const src = shortSource(r.source);
  const framework = r.stack?.apps[0]?.framework;
  if (/\/targets\/vuln-[\w-]+$/.test(src) && framework) return `${framework} demo`;
  if (/^OWASP\/NodeGoat/i.test(src)) return r.benchmark ? "OWASP NodeGoat · full benchmark" : "OWASP NodeGoat";
  return src.split("/tree/")[0];
}

/** Two significant figures, as in the README's cost table: $0.0075, $0.065, $0.15. */
function money(usd: number): string {
  if (usd >= 1) return `$${usd.toFixed(2)}`;
  return `$${Number(usd.toPrecision(2))}`;
}

/** How many saved runs the page shows before the visitor asks for the rest. */
const INITIAL_RUNS = 3;

/** Saved runs from the laptop, with full sandbox proof, so the public page still shows the whole story. */
export function Gallery({ onOpen }: { onOpen: (runId: string) => void }) {
  const [runs, setRuns] = useState<RunSummary[] | null>(null);
  const [failed, setFailed] = useState(false);
  // the gallery is long (one card per saved run); the first row shows, the rest sit behind the CTA
  const [showAll, setShowAll] = useState(false);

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
  const collapsible = featured.length > INITIAL_RUNS;
  const shown = collapsible && !showAll ? featured.slice(0, INITIAL_RUNS) : featured;
  return (
    <>
      <RunList
        id="saved"
        title="Saved runs"
        note="Full runs in the Docker sandbox. Open one to replay every step."
        runs={shown}
        total={featured.length}
        onOpen={onOpen}
      />
      {collapsible && (
        <button
          type="button"
          onClick={() => setShowAll((v) => !v)}
          aria-expanded={showAll}
          aria-controls="saved-runs"
          className="mt-4 flex w-full items-center justify-center gap-2 border border-border py-3.5 text-[15px] font-medium text-foreground transition-colors hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
        >
          {showAll ? "Show fewer runs" : `Show all ${featured.length} runs`}
          <span
            aria-hidden
            className={cn("inline-block font-normal text-muted-foreground transition-transform", showAll && "rotate-180")}
          >
            ↓
          </span>
        </button>
      )}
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
  total,
}: {
  id: string;
  title: string;
  note?: string;
  runs: RunSummary[];
  onOpen: (runId: string) => void;
  small?: boolean;
  /** The full count for the heading when only some runs are shown. */
  total?: number;
}) {
  if (runs.length === 0) return null;
  return (
    <section id={id} aria-labelledby={`${id}-title`} className={cn("flex flex-col gap-5", small ? "mt-14" : "mt-24")}>
      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-2">
        <h2
          id={`${id}-title`}
          className={cn(
            "font-heading tracking-[-0.03em]",
            small ? "text-2xl font-semibold" : "text-[clamp(2.25rem,5vw,4rem)] leading-[1.02] font-semibold tracking-[-0.045em]",
          )}
        >
          {title}
          <span className="ml-3 font-mono text-sm font-normal tracking-normal text-muted-foreground">{total ?? runs.length}</span>
        </h2>
        {note && <p className="max-w-[60ch] text-sm text-muted-foreground">{note}</p>}
      </div>
      {!small ? (
        <ul id={`${id}-runs`} className="grid list-none gap-4 p-0 sm:grid-cols-2 lg:grid-cols-3">
          {runs.map((r) => (
            <li key={r.run_id} className="flex">
              <RunCard run={r} onOpen={onOpen} />
            </li>
          ))}
        </ul>
      ) : (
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
                    {r.proven
                      ? `${r.proven.tags?.title ?? r.proven.vuln_type} on ${r.proven.route}`
                      : r.chain?.proven
                        ? r.chain.title
                        : r.summary ?? `${r.findings} path${r.findings === 1 ? "" : "s"} scored`}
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
      )}
    </section>
  );
}

/** A featured run as a card: the stack, the finding, the proof chain and what the run cost. */
function RunCard({ run: r, onOpen }: { run: RunSummary; onOpen: (runId: string) => void }) {
  const o = outcome(r);
  const app = r.stack?.apps[0];
  const title = r.proven
    ? r.proven.tags?.title ?? r.proven.vuln_type
    : r.chain?.proven
      ? r.chain.title
      : r.summary ?? `${r.findings} paths scored`;
  // Only the stages the run recorded: judged proof is labelled as such, and "Patched" /
  // "Re-attacked" appear only when the run reports a verified fix.
  const chain = r.proven
    ? [
        { label: r.proof === "judged" ? "Exploited (judged)" : "Exploited", tone: "bg-exploit" },
        ...(r.fixed
          ? [
              { label: "Patched", tone: "bg-muted-foreground" },
              { label: "Re-attacked", tone: "bg-fixed" },
            ]
          : []),
      ]
    : [];
  return (
    <button
      type="button"
      onClick={() => onOpen(r.run_id)}
      className="group flex w-full flex-col gap-5 bg-card p-6 text-left shadow-card transition-[box-shadow,transform] hover:-translate-y-0.5 hover:shadow-popover focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring motion-reduce:hover:translate-y-0"
    >
      <span className="flex items-center gap-3">
        {app && (
          <span role="img" aria-label={stackIconLabel(app)} className="inline-flex size-11 shrink-0 items-center justify-center bg-background shadow-popover">
            <StackIcon app={app} size={26} />
          </span>
        )}
        <span className="flex min-w-0 flex-col">
          <span className="font-heading text-lg leading-tight font-semibold tracking-[-0.02em] text-balance">{runName(r)}</span>
          {app && <span className="font-mono text-[11px] text-muted-foreground">{app.language}</span>}
        </span>
        <span aria-hidden className="ml-auto text-muted-foreground transition-transform group-hover:translate-x-0.5">→</span>
      </span>

      <span className="flex flex-col gap-1">
        <span className="text-[15px] font-medium">{title}</span>
        {r.proven && <span className="truncate font-mono text-xs text-muted-foreground">{r.proven.route}</span>}
        {r.benchmark && <span className="text-xs text-muted-foreground">{r.benchmark.split(" (")[0].split(";")[0]}</span>}
      </span>

      {chain.length > 0 && (
        <span className="flex items-center gap-1.5" aria-label={chain.map((c) => c.label).join(", then ")}>
          {chain.map((c, i) => (
            <span key={c.label} className="flex min-w-0 flex-1 flex-col gap-1.5">
              <span className={cn("h-1", c.tone)} />
              <span className="truncate font-mono text-[10px] uppercase tracking-[0.08em] text-muted-foreground">
                {String(i + 1).padStart(2, "0")} {c.label}
              </span>
            </span>
          ))}
        </span>
      )}

      <span className="mt-auto flex items-center justify-between gap-3 border-t border-border pt-4">
        <Badge variant={o.variant}>{o.text}</Badge>
        {r.spend && (
          <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
            {r.spend.calls} calls · <span className="text-foreground">{money(r.spend.cost_usd)}</span>
          </span>
        )}
      </span>
    </button>
  );
}
